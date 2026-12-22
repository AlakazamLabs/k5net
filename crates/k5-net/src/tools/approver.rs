//! The Mac approver (control §1): an approval key made in this Mac's Secure
//! Enclave (`alg 2`, ECDSA P-256), which signs only after Touch ID. **This tool** asks it
//! to sign only what the tool built itself from the object's own bytes, with a prompt
//! built from the same bytes. **The key itself** signs whatever any process of the key
//! file's user (root here) on this Mac hands the Enclave, after one touch (control §1:
//! "only as good as" the machine whose screen it relies on): the touch, with the prompt
//! read, is the only gate.
//!
//! ```text
//! k5net approver enroll --name <name> [--unlock touch-id-or-password | touch-id] [--replace] [--network-id <id> | --config PATH] [--approver-dir DIR]
//! k5net approver promote <name> [--approver-dir DIR] [--config PATH]
//! k5net approver show <name> [--approver-dir DIR]
//! k5net approver check <name> [--approver-dir DIR]
//! ```
//!
//! **The key and its files.** `enroll` makes the key in the Enclave (crate `k5-enclave`:
//! never permanent, never exportable; the protection `WhenUnlockedThisDeviceOnly`). Its
//! access control, for private-key use, is the owner's choice at enrolment (the owner's
//! ruling): `--unlock touch-id-or-password`, the default,
//! is Touch ID or the Mac's login password (`userPresence`); `--unlock touch-id` is
//! Touch ID with the fingers enrolled now and no password (`biometryCurrentSet`). The
//! key file keeps which (its access byte), the record says it (`unlock …`), and `show`
//! and `check` print it. What is kept is the blob that Enclave wrapped it in:
//! useless on any other Mac. In the approver directory ([`DEFAULT_DIR`], or
//! `--approver-dir`; created 0700, and refused unless it is a real directory, this
//! user's, that no one else can write):
//! - `<name>.key`: the blob, paired with the key record, the public key and the blob's
//!   hash ([`KeyFile`]). Mode 0600, created new (`O_CREAT | O_EXCL`, never following a
//!   link), written, synced.
//! - `<name>.record`: the public key record, to carry to the machine that makes the
//!   network, where the network's configuration names it (`approver <file>`). Nothing
//!   in it is secret.
//!
//! **Each load is judged:** the file is read only if it is a regular file of this user's
//! at mode 0600 (opened with `O_NOFOLLOW`); the blob's hash must be the one the file
//! pairs it with (a swapped blob is refused before the Enclave is asked); the record must
//! be the public key's; and then the Enclave's own key must have that public key and
//! that access control, read back (`k5-enclave`'s `load`).
//!
//! **Re-enrolment** (a new key, the old one dropped by a re-root, control §5.6):
//! `enroll --replace` makes the new key as `<name>.new.key` and `<name>.new.record` and
//! leaves the old one in use. Its enrolment fingerprint is shown under the network's id
//! (`--network-id`, or this machine's configuration's), to be typed into the plan of the
//! re-root that lists it and drops the old one (`k5net reroot build`). Once this
//! machine's own roster lists the new key, `promote` renames the new files over the old
//! ones, each in one atomic `rename`.
//!
//! **What is signed, and what the prompt says** ([`Prepared`]): both are made together,
//! by this tool, from one object's bytes. The digest is computed here from the whole
//! object (never handed in), and the prompt's text from what k5-roster's review of THOSE
//! bytes says, against this machine's own roster. A signature is then checked under the
//! key file's own record before it is used ([`approve_with`]).
//!
//! **As root, the Enclave work runs as the user** ([`enclave_runner`]): root has no
//! enrolled fingers, so a key of the enrolled fingers can be neither made nor used by a
//! process of uid 0. The commands run as root (`sudo`) for their files; each Enclave
//! operation (make, restore and judge, sign, decrypt) runs in a child, this same program
//! run again as [`HELPER_COMMAND`] with the uid and gid of the user who ran sudo, who
//! must be the user at the Mac's screen (k5-enclave's `asuser`). The files stay root's,
//! read and written by this process; the child gets the blob, the public key it must
//! restore to, the access, and the digest and prompt built here, and opens no file.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use k5control::entry::{Body, Change};
use k5control::objects::{Invite, Notice};
use k5control::sig::{TOKEN_SIG_LEN, token_verify};
use k5control::state::{KEY_RECORD_LEN, State};
use k5p_crypto::Provider;
use k5roster::approve::{Object, Refused, Shown, review, review_object};
use k5roster::reroot::Machine;

use super::{Fail, Opts, load_config, name_text, own_machine, role_name, short, state_name};
use crate::hex;

/// Where approver keys are kept unless `--approver-dir` says otherwise: root's, 0700.
pub const DEFAULT_DIR: &str = "/var/db/k5net-approver";

/// The first bytes of a key file.
pub const KEY_MAGIC: &[u8; 8] = b"k5netapr";
/// The key file's version.
pub const KEY_VERSION: u8 = 1;
/// The longest blob a key file holds (the Enclave's are 311 bytes).
pub const MAX_BLOB: usize = 2048;
/// The longest key file read.
const MAX_FILE: usize = 8 + 1 + 1 + KEY_RECORD_LEN + 65 + 32 + 2 + MAX_BLOB;

/// The usage.
pub const USAGE: &str = "\
usage (the Mac approver: a Secure Enclave key, unlocked for every signature):
  k5net approver enroll --name <name> [--unlock touch-id-or-password | touch-id] [--replace] [--network-id <64 hex> | --config PATH] [--approver-dir DIR]
      --unlock: touch-id-or-password (the default) or touch-id (Touch ID alone, no password)
  k5net approver promote <name> [--approver-dir DIR] [--config PATH]
  k5net approver show <name> [--approver-dir DIR]
  k5net approver check <name> [--approver-dir DIR]   (the owner's check: Touch ID, the longest prompt)";

/// `O_NOFOLLOW`: open refuses a symbolic link in the last part of the path.
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
/// `O_NOFOLLOW`: open refuses a symbolic link in the last part of the path.
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400_000;

// ---------------------------------------------------------------------------------------
// The access an approver key has.

/// The access control a key file says its key was made with: byte 9 of the file. Touch
/// ID with the enrolled fingers alone (`--unlock touch-id`, the stricter choice).
pub const ACCESS_TOUCH_ID: u8 = 0;
/// Touch ID or the Mac's login password (`userPresence`; `--unlock touch-id-or-password`):
/// the default, by the owner's ruling.
pub const ACCESS_TOUCH_ID_OR_PASSWORD: u8 = 3;
/// `--unlock`'s word, and the record's, for [`ACCESS_TOUCH_ID`].
pub const UNLOCK_TOUCH_ID: &str = "touch-id";
/// `--unlock`'s word, and the record's, for [`ACCESS_TOUCH_ID_OR_PASSWORD`].
pub const UNLOCK_TOUCH_ID_OR_PASSWORD: &str = "touch-id-or-password";
/// Test only: private-key use alone (the headless tests).
pub const ACCESS_TEST_PRIVATE_KEY_USE: u8 = 1;
/// Test only: user presence (the refusal path, with no one there).
pub const ACCESS_TEST_USER_PRESENCE: u8 = 2;

/// The Enclave access for a key file's access byte. A build without the test feature
/// knows the two real ones alone, and refuses a key made for the tests.
pub fn access_of(byte: u8) -> Result<k5enclave::Access, Fail> {
    match byte {
        ACCESS_TOUCH_ID => Ok(k5enclave::Access::TouchId),
        ACCESS_TOUCH_ID_OR_PASSWORD => Ok(k5enclave::Access::TouchIdOrPassword),
        #[cfg(feature = "dev-approver-test")]
        ACCESS_TEST_PRIVATE_KEY_USE => Ok(k5enclave::Access::TestPrivateKeyUse),
        #[cfg(feature = "dev-approver-test")]
        ACCESS_TEST_USER_PRESENCE => Ok(k5enclave::Access::TestUserPresence),
        #[cfg(not(feature = "dev-approver-test"))]
        ACCESS_TEST_PRIVATE_KEY_USE | ACCESS_TEST_USER_PRESENCE => Err(Fail::no(
            "this key was made for the tests, with no Touch ID: this build signs only with a \
             key that needs Touch ID. Nothing was signed",
        )),
        other => Err(Fail::no(format!(
            "an access byte {other} no approver key has: not a key file this version reads"
        ))),
    }
}

/// The access byte of an Enclave access.
pub fn access_byte(access: k5enclave::Access) -> u8 {
    match access {
        k5enclave::Access::TouchId => ACCESS_TOUCH_ID,
        k5enclave::Access::TouchIdOrPassword => ACCESS_TOUCH_ID_OR_PASSWORD,
        #[cfg(feature = "dev-approver-test")]
        k5enclave::Access::TestPrivateKeyUse => ACCESS_TEST_PRIVATE_KEY_USE,
        #[cfg(feature = "dev-approver-test")]
        k5enclave::Access::TestUserPresence => ACCESS_TEST_USER_PRESENCE,
    }
}

/// The access `--unlock` names: Touch ID or the password when none is given (the
/// default), `touch-id` for Touch ID alone. Anything else is a usage error.
pub fn unlock_of(word: Option<&str>) -> Result<k5enclave::Access, Fail> {
    match word {
        None | Some(UNLOCK_TOUCH_ID_OR_PASSWORD) => Ok(k5enclave::Access::TouchIdOrPassword),
        Some(UNLOCK_TOUCH_ID) => Ok(k5enclave::Access::TouchId),
        Some(other) => Err(Fail::usage(format!(
            "--unlock {other}: it is {UNLOCK_TOUCH_ID_OR_PASSWORD} (the default) or \
             {UNLOCK_TOUCH_ID}"
        ))),
    }
}

/// The word an access byte is written and shown as (the record's `unlock` line, `show`).
pub fn unlock_word(access: u8) -> &'static str {
    match access {
        ACCESS_TOUCH_ID => UNLOCK_TOUCH_ID,
        ACCESS_TOUCH_ID_OR_PASSWORD => UNLOCK_TOUCH_ID_OR_PASSWORD,
        ACCESS_TEST_PRIVATE_KEY_USE => "test-private-key-use",
        ACCESS_TEST_USER_PRESENCE => "test-user-presence",
        _ => "unknown",
    }
}

/// The access byte of a record's `unlock` word: the two real ones in every build, the
/// tests' in a build with the test feature.
fn unlock_byte(word: &str) -> Option<u8> {
    match word {
        UNLOCK_TOUCH_ID => Some(ACCESS_TOUCH_ID),
        UNLOCK_TOUCH_ID_OR_PASSWORD => Some(ACCESS_TOUCH_ID_OR_PASSWORD),
        #[cfg(feature = "dev-approver-test")]
        "test-private-key-use" => Some(ACCESS_TEST_PRIVATE_KEY_USE),
        #[cfg(feature = "dev-approver-test")]
        "test-user-presence" => Some(ACCESS_TEST_USER_PRESENCE),
        _ => None,
    }
}

/// What an access byte means, in words, for `show` and the enrolment screen.
pub fn unlock_said(access: u8) -> &'static str {
    match access {
        ACCESS_TOUCH_ID => {
            "Touch ID with the fingers enrolled when it was made, and no password; a finger \
             added or removed kills the key"
        }
        ACCESS_TOUCH_ID_OR_PASSWORD => {
            "Touch ID or this Mac's login password; a finger added or removed does not kill \
             the key"
        }
        _ => "a test key's access, with no person",
    }
}

/// The `unlock …` line `show`, `check` and the enrolment screen print.
pub fn unlock_line(access: u8) -> String {
    format!("unlock {} ({})", unlock_word(access), unlock_said(access))
}

// ---------------------------------------------------------------------------------------
// The files.

/// An approver's key file: the blob, paired with what it must restore to.
///
/// `magic[8] ‖ version[1] ‖ access[1] ‖ record[34] ‖ public[65] ‖ SHA-256(blob)[32] ‖
/// blob_len[2] (little-endian) ‖ blob` (K5P's HASH, which is SHA-256).
///
/// The hash guards against a mix-up (another key file's blob put with this record, a
/// blob cut or damaged), not against a writer: it is no MAC, and whoever can write the
/// file can write a matching hash. What stands against a writer is the Enclave's own
/// check at every load, that the key restored is the record's.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyFile {
    /// The access control the key was made with ([`access_of`]).
    pub access: u8,
    /// The key record (control §1: `alg 2`, the compressed point).
    pub record: [u8; KEY_RECORD_LEN],
    /// The public key, X9.63 (`04 ‖ x ‖ y`).
    pub public: [u8; 65],
    /// The key wrapped by this Mac's Enclave.
    pub blob: Vec<u8>,
}

impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFile")
            .field("access", &self.access)
            .field("record", &hex::encode(&self.record))
            .field("blob_len", &self.blob.len())
            .finish_non_exhaustive()
    }
}

impl KeyFile {
    /// The file's bytes.
    pub fn encode<P: Provider>(&self, p: &P) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_FILE);
        out.extend_from_slice(KEY_MAGIC);
        out.push(KEY_VERSION);
        out.push(self.access);
        out.extend_from_slice(&self.record);
        out.extend_from_slice(&self.public);
        out.extend_from_slice(&p.hash(&[&self.blob]));
        out.extend_from_slice(&(self.blob.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.blob);
        out
    }

    /// Reads a key file's bytes: exact, the blob's hash the one paired with it, and the
    /// record the public key's.
    pub fn decode<P: Provider>(p: &P, b: &[u8]) -> Result<KeyFile, String> {
        let head = 8 + 1 + 1 + KEY_RECORD_LEN + 65 + 32 + 2;
        if b.len() < head || &b[..8] != KEY_MAGIC || b[8] != KEY_VERSION {
            return Err("not an approver key file this version reads".into());
        }
        let access = b[9];
        let record: [u8; KEY_RECORD_LEN] = b[10..44].try_into().expect("34 bytes");
        let public: [u8; 65] = b[44..109].try_into().expect("65 bytes");
        let hash: [u8; 32] = b[109..141].try_into().expect("32 bytes");
        let len = usize::from(u16::from_le_bytes([b[141], b[142]]));
        let blob = &b[head..];
        if len == 0 || len > MAX_BLOB || blob.len() != len {
            return Err("its blob is not the length it says".into());
        }
        if p.hash(&[blob]) != hash {
            return Err(
                "its blob is not the one the file pairs with its key (a blob from \
                        another key file?)"
                    .into(),
            );
        }
        if k5enclave::der::key_record(&public).ok() != Some(record) {
            return Err("its key record is not its public key's".into());
        }
        Ok(KeyFile {
            access,
            record,
            public,
            blob: blob.to_vec(),
        })
    }
}

/// A key record's fingerprint, for screens: [`super::key_fp`], 128 bits of the whole
/// record.
pub fn fingerprint<P: Provider>(p: &P, record: &[u8; KEY_RECORD_LEN]) -> String {
    super::key_fp(p, record)
}

/// The longest prompt text: a Touch ID dialog shows a few lines. What does not fit is
/// counted ("and N more, on the screen"); the entry's id, its network and every word of
/// authority always fit (the owner's checklist, RUN-SHEET R7, checks the whole prompt
/// shows).
pub const MAX_PROMPT: usize = 1024;

/// `head`, then each of `parts` while the whole stays within [`MAX_PROMPT`] characters;
/// the parts that do not fit are counted at the end.
pub fn bounded_prompt(head: String, parts: &[String]) -> String {
    let mut t = head;
    for (i, part) in parts.iter().enumerate() {
        let left = parts.len() - i;
        let tail = format!("; and {left} more, on the screen");
        if t.chars().count() + 2 + part.chars().count() + tail.chars().count() > MAX_PROMPT {
            t.push_str(&tail);
            return t;
        }
        t.push_str("; ");
        t.push_str(part);
    }
    t
}

/// The approver directory, made if it is not there (mode 0700, and on macOS excluded
/// from Time Machine: [`exclude_from_backups`]), and judged: a real directory (not a
/// link), this user's, that no other user can read or write.
pub fn approver_dir(dir: &Path, make: bool) -> Result<(), Fail> {
    if make && fs::symlink_metadata(dir).is_err() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| Fail::no(format!("{}: {e}", dir.display())))?;
        if let Err(why) = exclude_from_backups(dir) {
            let _ = fs::remove_dir(dir);
            return Err(Fail::no(format!(
                "{}: not excluded from Time Machine ({why}); the directory was removed and \
                 nothing was made",
                dir.display()
            )));
        }
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        Fail::no(format!(
            "{}: {e} (`k5net approver enroll` makes it)",
            dir.display()
        ))
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if !meta.file_type().is_dir() {
        return Err(Fail::no(format!(
            "{}: not a directory (a link is refused)",
            dir.display()
        )));
    }
    if meta.uid() != k5net_io::process::euid() || mode & 0o077 != 0 {
        return Err(Fail::no(format!(
            "{}: owner {} mode {mode:o}; the approver directory is this user's ({}) alone, \
             mode 0700",
            dir.display(),
            meta.uid(),
            k5net_io::process::euid()
        )));
    }
    Ok(())
}

/// `tmutil`, by its full path.
#[cfg(target_os = "macos")]
const TMUTIL: &str = "/usr/bin/tmutil";

/// The approver directory kept out of Time Machine's backups (macOS): `tmutil
/// addexclusion`, the sticky exclusion, which goes with the directory (the extended
/// attribute `com.apple.metadata:com_apple_backup_excludeItem`). Its blobs are useless
/// to any other Mac's Enclave, but a backup would keep a copy of each, the standby's
/// sealed seed among them, past their deletion here. Nothing to do on another system.
pub fn exclude_from_backups(dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let o = std::process::Command::new(TMUTIL)
            .arg("addexclusion")
            .arg(dir)
            .output()
            .map_err(|e| format!("{TMUTIL}: {e}"))?;
        if !o.status.success() {
            return Err(format!(
                "{TMUTIL} addexclusion: {}: {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        match backup_excluded(dir)? {
            true => Ok(()),
            false => Err(format!(
                "{TMUTIL} addexclusion left it without the exclusion"
            )),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Whether `dir` carries Time Machine's sticky exclusion (macOS): its extended attribute
/// `com.apple.metadata:com_apple_backup_excludeItem`, read with `xattr`. Not `tmutil
/// isexcluded`, which also says excluded for a folder under one that is (a temporary
/// folder), so it would not show the attribute missing here.
#[cfg(target_os = "macos")]
pub fn backup_excluded(dir: &Path) -> Result<bool, String> {
    let o = std::process::Command::new("/usr/bin/xattr")
        .arg("-p")
        .arg(BACKUP_EXCLUDE_ATTR)
        .arg(dir)
        .output()
        .map_err(|e| format!("/usr/bin/xattr: {e}"))?;
    if o.status.success() {
        return Ok(true);
    }
    let err = String::from_utf8_lossy(&o.stderr);
    if err.contains("No such xattr") {
        Ok(false)
    } else {
        Err(format!("/usr/bin/xattr: {}", err.trim()))
    }
}

/// The extended attribute of Time Machine's sticky exclusion.
pub const BACKUP_EXCLUDE_ATTR: &str = "com.apple.metadata:com_apple_backup_excludeItem";

/// Whether [`DEFAULT_DIR`] carried Time Machine's exclusion when the daemon started: read
/// then, as root, before it gave root up (`run`). The loop that answers `doctor` runs as
/// `_k5net` on macOS, and can't read the extended attributes of a directory root's alone
/// (0700). `None` inside: no approver directory on this machine, or not macOS.
static BACKUPS_AT_START: std::sync::OnceLock<Option<Result<bool, String>>> =
    std::sync::OnceLock::new();

/// Reads [`DEFAULT_DIR`]'s Time Machine exclusion, once, for `doctor`
/// ([`backups_at_start`]). Called by `k5net run` as root, before the daemon narrows itself.
pub fn note_backups_at_start() {
    BACKUPS_AT_START.get_or_init(|| backups_now(Path::new(DEFAULT_DIR)));
}

/// What [`note_backups_at_start`] read: `None` if it never ran (a test's daemon).
pub fn backups_at_start() -> Option<&'static Option<Result<bool, String>>> {
    BACKUPS_AT_START.get()
}

/// `dir`'s Time Machine exclusion now, if it is there and this is macOS.
pub fn backups_now(dir: &Path) -> Option<Result<bool, String>> {
    if fs::symlink_metadata(dir).is_err() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        Some(backup_excluded(dir))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// `doctor`'s line for the approver directory's exclusion from Time Machine, from what was
/// read at start-up: ok, `fail` when it is not excluded (with the command that excludes
/// it), `warn` when it could not be read.
pub fn backups_check_text(dir: &Path, read: &Result<bool, String>) -> (&'static str, String) {
    match read {
        Ok(true) => (
            "ok",
            format!(
                "{} is excluded from Time Machine (read at the daemon's start, as root)",
                dir.display()
            ),
        ),
        Ok(false) => (
            "fail",
            format!(
                "{} is NOT excluded from Time Machine (read at the daemon's start): a backup \
                 keeps copies of the approver's and the standby's sealed blobs past their \
                 deletion here. Exclude it: sudo tmutil addexclusion {}; a restart of the \
                 daemon checks again",
                dir.display(),
                dir.display()
            ),
        ),
        Err(e) => (
            "warn",
            format!(
                "{}: its Time Machine exclusion could not be read at the daemon's start: {e}",
                dir.display()
            ),
        ),
    }
}

/// The folders above the approver directory, judged as the signer key's are
/// (`sealed::judge_plain`): each, its links resolved, up to `/`, must be root's (uid 0)
/// and neither group- nor world-writable, or whoever can write there could swap the
/// directory below it. The program checks this before it uses the directory
/// ([`main`], [`Enclave`]); the first folder that breaks the rule is named.
pub fn check_parents(dir: &Path) -> Result<(), Fail> {
    // The directory itself may not be made yet, and is never a link (approver_dir).
    let parent = match dir.parent() {
        Some(x) if !x.as_os_str().is_empty() => x,
        _ => Path::new("."),
    };
    let real =
        fs::canonicalize(parent).map_err(|e| Fail::no(format!("{}: {e}", parent.display())))?;
    let mut chain = Vec::new();
    let mut d = Some(real.as_path());
    while let Some(x) = d {
        let m = fs::metadata(x).map_err(|e| Fail::no(format!("{}: {e}", x.display())))?;
        chain.push((x.to_path_buf(), m.uid(), m.mode() & 0o7777));
        d = x.parent();
    }
    judge_parents(&chain).map_err(Fail::no)
}

/// [`check_parents`]'s rule over each folder's path, owner and mode, nearest first.
pub fn judge_parents(chain: &[(PathBuf, u32, u32)]) -> Result<(), String> {
    for (path, uid, mode) in chain {
        if mode & 0o022 != 0 {
            return Err(format!(
                "{} is group- or world-writable (mode {mode:o}): anyone who can write there \
                 could swap the approver directory below it",
                path.display()
            ));
        }
        if *uid != 0 {
            return Err(format!(
                "{} is owned by uid {uid}, not root: its owner could swap the approver \
                 directory below it (the folders above it are root's alone)",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Writes a new file in the approver directory: created new (never over one that is
/// there, never through a link), mode 0600, written and synced, and the directory
/// synced.
pub fn write_private_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), Fail> {
    let path = dir.join(name);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Fail::no(format!(
                    "{} exists: an approver key is never written over",
                    path.display()
                ))
            } else {
                Fail::no(format!("{}: {e}", path.display()))
            }
        })?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    if let Err(e) = written {
        drop(f);
        let _ = fs::remove_file(&path);
        return Err(Fail::no(format!("{}: {e}", path.display())));
    }
    sync_dir(dir)
}

fn sync_dir(dir: &Path) -> Result<(), Fail> {
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| Fail::no(format!("{}: {e}", dir.display())))
}

/// Reads a file of the approver directory: opened without following a link, and only a
/// regular file of this user's at mode 0600.
pub fn read_private(path: &Path) -> Result<Vec<u8>, Fail> {
    read_private_max(path, MAX_FILE)
}

/// [`read_private`], reading at most `max` bytes and one more (so that a longer file is
/// refused by its reader as the wrong length, never cut to fit).
pub fn read_private_max(path: &Path, max: usize) -> Result<Vec<u8>, Fail> {
    let shown = path.display();
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| Fail::no(format!("{shown}: {e}")))?;
    let meta = f
        .metadata()
        .map_err(|e| Fail::no(format!("{shown}: {e}")))?;
    let mode = meta.permissions().mode() & 0o777;
    if !meta.file_type().is_file() || meta.uid() != k5net_io::process::euid() || mode != 0o600 {
        return Err(Fail::no(format!(
            "{shown}: owner {} mode {mode:o}; an approver file is a regular file of this \
             user's ({}), mode 0600",
            meta.uid(),
            k5net_io::process::euid()
        )));
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|e| Fail::no(format!("{shown}: {e}")))?;
    Ok(b)
}

/// An approver's public record file's text.
pub fn record_text(name: &str, record: &[u8; KEY_RECORD_LEN], access: u8) -> String {
    format!(
        "k5net approver record\nname {name}\nkey {}\nunlock {}\n",
        hex::encode(record),
        unlock_word(access)
    )
}

/// Reads an approver's record file (a network configuration's `approver` line): its name and its key record,
/// a P-256 one (`alg 2`).
pub fn read_record_file(path: &Path) -> Result<(String, [u8; KEY_RECORD_LEN]), Fail> {
    read_record(path).map(|r| (r.name, r.key))
}

/// An approver's record file, read: its name, its key record, and how the key unlocks
/// (its access byte).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproverRecord {
    /// The approver's name.
    pub name: String,
    /// Its key record (`alg 2`).
    pub key: [u8; KEY_RECORD_LEN],
    /// How its key unlocks: the access byte its `unlock` line names, or
    /// [`ACCESS_TOUCH_ID`] for a record with none (one written before the choice).
    pub unlock: u8,
}

/// [`read_record_file`], with the record's `unlock` line: a word this build knows, said
/// once; none reads as `touch-id`.
pub fn read_record(path: &Path) -> Result<ApproverRecord, Fail> {
    let shown = path.display();
    let text = fs::read_to_string(path).map_err(|e| Fail::no(format!("{shown}: {e}")))?;
    let mut lines = text.lines();
    if lines.next() != Some("k5net approver record") {
        return Err(Fail::no(format!(
            "{shown}: not an approver record (`k5net approver enroll` writes one)"
        )));
    }
    let (mut name, mut key, mut unlock) = (None, None, None);
    for l in lines {
        match l.split_once(' ') {
            Some(("name", v)) if state_name(v).is_some() => name = Some(v.to_string()),
            Some(("key", v)) => key = hex::decode::<KEY_RECORD_LEN>(v),
            Some(("unlock", v)) if unlock.is_none() => {
                unlock = Some(unlock_byte(v).ok_or_else(|| {
                    Fail::no(format!(
                        "{shown}: unlock {v:?}: it is {UNLOCK_TOUCH_ID_OR_PASSWORD} or \
                         {UNLOCK_TOUCH_ID}"
                    ))
                })?)
            }
            _ => return Err(Fail::no(format!("{shown}: a line it can't read: {l:?}"))),
        }
    }
    let (Some(name), Some(key)) = (name, key) else {
        return Err(Fail::no(format!(
            "{shown}: a name and a key are each needed"
        )));
    };
    if key[0] != 2 || k5control::keys::p256_well_formed(&key[1..]).is_err() {
        return Err(Fail::no(format!(
            "{shown}: not an Enclave approver's key record (alg 2, a P-256 point)"
        )));
    }
    Ok(ApproverRecord {
        name,
        key,
        unlock: unlock.unwrap_or(ACCESS_TOUCH_ID),
    })
}

// ---------------------------------------------------------------------------------------
// What is signed, and the prompt.

/// What an approval key signs and the Touch ID prompt that goes with it, made together
/// from one object's bytes by [`Prepared::entry`], [`Prepared::birth`] or
/// [`Prepared::invite`], and by nothing else: its fields are private, so no caller can
/// pair a prompt with another digest.
///
/// ```compile_fail
/// let p = k5net_daemon::tools::approver::Prepared {
///     reason: String::new(),
///     digest: [0; 32],
///     record: [0; 34],
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    reason: String,
    digest: [u8; 32],
    record: [u8; KEY_RECORD_LEN],
}

impl Prepared {
    /// The prompt's text.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The digest to sign: `HASH(label ‖ the object's bytes)`, computed here.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The approval key it was prepared for.
    pub fn record(&self) -> &[u8; KEY_RECORD_LEN] {
        &self.record
    }

    /// An ordinary entry's body, as this machine's own roster judges it (k5-roster's
    /// review: `prev` its own head, the change applied to its own state and
    /// `state_hash` checked): the prompt is every effect the review found, worded as the
    /// screen words it, and the digest the one the review computed from the same bytes.
    pub fn entry<P: Provider>(
        p: &P,
        machine: &Machine,
        body: &[u8],
        record: &[u8; KEY_RECORD_LEN],
    ) -> Result<(Prepared, Shown), Refused> {
        let shown = review(p, machine, body, Some(record))?;
        let mut effects: Vec<String> = shown
            .warning
            .iter()
            .chain(&shown.lines)
            .map(|l| super::approve::line_text(p, machine, l))
            .collect();
        let b = Body::decode(body).map_err(Refused::Malformed)?;
        // A rules change: the rules block it leaves, as the screen shows it.
        if let Some(line) = b
            .change(p)
            .ok()
            .and_then(|c| super::approve::rules_after_line(p, &c))
        {
            effects.push(line);
        }
        let reason = bounded_prompt(
            format!(
                "approve k5net entry {} on network {} (epoch {})",
                hex::encode(&shown.entry_id),
                short(&b.network_id),
                b.epoch
            ),
            &effects,
        );
        Ok((
            Prepared {
                reason,
                digest: shown.digest,
                record: *record,
            },
            shown,
        ))
    }

    /// A re-root's body, as this machine's own roster judges it (k5-roster's review:
    /// built on its own head, judged as a machine judges a re-root's body, every lift and
    /// veto in force carried) with the approval form this approval makes (`form`, said
    /// before the touch). The prompt always holds the entry's id, its head and epochs,
    /// the form, the whole new state's fingerprint and every line of the warning block;
    /// the difference follows as far as it fits, the rest counted. The digest is the
    /// review's, under `"k5r reroot"` (control §4.3).
    pub fn reroot<P: Provider>(
        p: &P,
        machine: &Machine,
        body: &[u8],
        record: &[u8; KEY_RECORD_LEN],
        form: &str,
    ) -> Result<(Prepared, Shown), Refused> {
        let shown = review(p, machine, body, Some(record))?;
        let b = Body::decode(body).map_err(Refused::Malformed)?;
        if b.change_type != k5control::entry::CHANGE_REROOT {
            return Err(Refused::Kind);
        }
        let screen = super::reroot::Screen::of(p, machine, &b, &shown, form);
        let reason = bounded_prompt(screen.prompt_head(), &screen.prompt_parts());
        let prepared = Prepared {
            reason,
            digest: shown.digest,
            record: *record,
        };
        Ok((prepared, shown))
    }

    /// A veto's signed part (bytes 0..134), as this machine's own roster judges it
    /// (k5-roster's `review_object`: this machine's base, two keys of its admin list, the
    /// vetoing one this device's and a token, never this device's own key vetoed). The
    /// prompt says whose key it vetoes as the state says it (its place and the entry that
    /// listed it), its fingerprint, the base and the digest.
    pub fn veto<P: Provider>(
        p: &P,
        machine: &Machine,
        signed: &[u8],
        record: &[u8; KEY_RECORD_LEN],
    ) -> Result<(Prepared, k5roster::approve::ShownObject), Refused> {
        let shown = review_object(p, machine, signed, record)?;
        let Object::Veto { vetoed, by } = &shown.what else {
            return Err(Refused::Kind);
        };
        let log = machine.log();
        let reason = bounded_prompt(
            format!(
                "approve a k5net VETO on network {}: {}; by THIS DEVICE {}; on base {}: every \
                 held re-root that key approves is void on this base; digest {}",
                short(&log.network_id()),
                super::reroot::key_shown_text(p, machine, vetoed),
                super::listed_key_fp(p, log, &by.key),
                short(&log.last_reroot()),
                hex::encode(&shown.digest)
            ),
            &[],
        );
        let digest = shown.digest;
        Ok((
            Prepared {
                reason,
                record: *record,
                digest,
            },
            shown,
        ))
    }

    /// A suspension notice's signed part (bytes 0..66), as this machine's own roster judges
    /// it (k5-roster's `review_object`: control §7's own list for a notice this key signs).
    /// The prompt says which machine is cut off, by its name and role in this machine's
    /// own roster, that it is at once, and what undoing it takes. `have`: the approvals
    /// given before this one.
    pub fn notice<P: Provider>(
        p: &P,
        machine: &Machine,
        signed: &[u8],
        record: &[u8; KEY_RECORD_LEN],
        have: usize,
    ) -> Result<(Prepared, k5roster::approve::ShownObject), Refused> {
        let shown = review_object(p, machine, signed, record)?;
        let Object::Notice {
            approvals_needed, ..
        } = &shown.what
        else {
            return Err(Refused::Kind);
        };
        // The notice's fields from the same bytes, with one approval of zeros behind them.
        let mut whole = signed.to_vec();
        whole.push(1);
        whole.extend_from_slice(record);
        whole.extend_from_slice(&[0; TOKEN_SIG_LEN]);
        let notice = Notice::decode(&whole).map_err(Refused::Malformed)?;
        let reason =
            super::suspend::prompt_text(machine, &notice, &shown.digest, have, *approvals_needed);
        let prepared = Prepared {
            digest: shown.digest,
            record: *record,
            reason,
        };
        Ok((prepared, shown))
    }

    /// Entry 0's body: judged by itself (control §2.4 E2: a birth with no network, no
    /// parent and epoch 0, a well-formed state whose hash is `state_hash`; this approver
    /// one of its tokens). This machine holds no roster yet, so the prompt is built from
    /// the entry's own state: the whole network.
    pub fn birth<P: Provider>(
        p: &P,
        body: &[u8],
        record: &[u8; KEY_RECORD_LEN],
    ) -> Result<(Prepared, State), String> {
        let b = Body::decode(body).map_err(|m| format!("not an entry's body ({m:?})"))?;
        if b.change_type != 0x00 || b.epoch != 0 || b.network_id != [0; 32] || b.prev != [0; 32] {
            return Err("not an entry 0 (a birth with no network, no parent and epoch 0)".into());
        }
        let Ok(Change::Birth(st)) = b.change(p) else {
            return Err("its state does not decode, or is not well formed (control §3)".into());
        };
        if st.hash(p) != b.state_hash {
            return Err("its state_hash is not its state's hash".into());
        }
        if !st.admin.contains(record) {
            return Err("this approver's key is not one of the approval keys it lists".into());
        }
        let (head, parts) = birth_text(p, &b.entry_id(p), &st, record);
        let reason = bounded_prompt(head, &parts);
        Ok((
            Prepared {
                reason,
                digest: b.approval_digest(p),
                record: *record,
            },
            *st,
        ))
    }

    /// The owner's check of a key before anything is approved with it (RUN-SHEET R0,
    /// `k5net approver check`): a digest no network object has (`HASH("k5net approver
    /// check" ‖ nonce)`: every object a token signs is under a `"k5r …"` label, control
    /// §1), and the longest prompt the tool makes ([`MAX_PROMPT`] characters, its last
    /// words `END OF PROMPT`), so the owner sees whether the whole of a prompt shows.
    pub fn check<P: Provider>(p: &P, record: &[u8; KEY_RECORD_LEN], nonce: &[u8; 16]) -> Prepared {
        let head = format!(
            "check this k5net approver key {} (it signs nothing a network accepts); the \
             longest prompt k5net shows follows, its last words END OF PROMPT",
            super::key_fp(p, record)
        );
        let mut reason = head;
        let mut n = 1;
        let end = " END OF PROMPT";
        loop {
            let word = format!(" word{n}");
            if reason.chars().count() + word.len() + end.len() > MAX_PROMPT {
                break;
            }
            reason.push_str(&word);
            n += 1;
        }
        reason.push_str(end);
        Prepared {
            reason,
            digest: p.hash(&[b"k5net approver check", nonce]),
            record: *record,
        }
    }

    /// An invite's approved part (bytes 0..169), as this machine's own roster judges it
    /// (k5-roster's `review_object`): the prompt gives the name, role, addresses and
    /// life the review read, and the nonce and epoch read from the same bytes.
    pub fn invite<P: Provider>(
        p: &P,
        machine: &Machine,
        approved_part: &[u8],
        record: &[u8; KEY_RECORD_LEN],
    ) -> Result<Prepared, String> {
        let shown = review_object(p, machine, approved_part, record)
            .map_err(|r| format!("the invite is not offered for approval: {r:?}"))?;
        let Object::Invite {
            name,
            role,
            v4,
            v6,
            life,
        } = shown.what
        else {
            return Err("the bytes were read as another object".into());
        };
        // The nonce and the epoch from the same bytes: the approved part, with an
        // approval and a co-signature of zeros behind it to make a whole invite.
        let mut whole = approved_part.to_vec();
        whole.resize(k5control::objects::INVITE_LEN, 0);
        let inv = Invite::decode(&whole).map_err(|m| format!("not an invite ({m:?})"))?;
        let reason = bounded_prompt(
            format!(
                "approve a k5net invite on network {}: {} ({}) at {} and {}, unbound for {} \
                 s, epoch {}, nonce {}, fingerprint {}",
                short(&inv.network_id),
                name_text(&name),
                role_name(role),
                Ipv4Addr::from(v4),
                Ipv6Addr::from(v6),
                life,
                inv.epoch,
                hex::encode(&inv.nonce),
                invite_fp(p, approved_part)
            ),
            &[],
        );
        Ok(Prepared {
            reason,
            digest: shown.digest,
            record: *record,
        })
    }
}

/// An invite's fingerprint: of its whole approved part (bytes 0..169), as the issuer's
/// screen and the approver's prompt both give it.
pub fn invite_fp<P: Provider>(p: &P, approved_part: &[u8]) -> String {
    super::fp128(p, b"k5net invite", approved_part)
}

/// The birth prompt: its head (the network's id and every word of authority, which
/// always fits [`MAX_PROMPT`]) and one part per hub and member (as many as fit).
fn birth_text<P: Provider>(
    p: &P,
    network: &[u8; 32],
    st: &State,
    mine: &[u8; KEY_RECORD_LEN],
) -> (String, Vec<String>) {
    let keys: Vec<String> = st
        .admin
        .iter()
        .map(|r| {
            format!(
                "alg {} {}{}",
                r[0],
                super::key_fp(p, r),
                if r == mine { " (THIS DEVICE)" } else { "" }
            )
        })
        .collect();
    let hold = |s: u32| {
        if s == 0 {
            "no".to_string()
        } else {
            format!("{s} s")
        }
    };
    let head = format!(
        "approve the birth of k5net network {}: approval keys {}; {} for a routine change, \
         {} for a removal; held re-roots: one token {}, one token and the recovery key {}, \
         the recovery key alone {}; signer {}; standby {}; rules {} ({}); {} hubs and {} \
         members",
        hex::encode(network),
        keys.join(", "),
        st.policy.routine_need,
        st.policy.remove_need,
        hold(st.policy.hold_one),
        hold(st.policy.hold_with_recovery),
        hold(st.policy.hold_recovery_alone),
        super::hybrid_fp(p, &st.signer),
        super::hybrid_fp(p, &st.standby),
        super::rules_fp(p, &st.rules),
        st.rules.len(),
        st.hubs.len(),
        st.members.len()
    );
    let parts = st
        .hubs
        .iter()
        .map(|h| format!("hub {} record {}", short(&h.peer_id), super::hub_fp(p, h)))
        .chain(st.members.iter().map(|m| {
            format!(
                "{} ({}) record {}",
                name_text(&m.name),
                role_name(m.role),
                super::member_fp(p, m)
            )
        }))
        .collect();
    (head, parts)
}

/// An approval key: an Enclave key ([`EnclaveKey`]) in the program. It signs a
/// [`Prepared`] and nothing else.
pub trait ApprovalKey {
    /// Its key record, as its key file pairs it.
    fn record(&self) -> [u8; KEY_RECORD_LEN];
    /// Its signature over `prepared`'s digest, after its prompt.
    fn sign(&self, prepared: &Prepared) -> Result<[u8; TOKEN_SIG_LEN], Fail>;
}

/// Where approval keys come from: in the program, this Mac's Enclave ([`Enclave`]).
pub trait KeySource {
    /// The approver `name` of the directory `dir`.
    fn open(&self, dir: &Path, name: &str) -> Result<Box<dyn ApprovalKey>, Fail>;
}

/// The approval `key`'s signature over what `prepared` holds, used only once it verifies
/// under the key's own record over `prepared`'s digest (control §1).
pub fn approve_with(
    key: &dyn ApprovalKey,
    prepared: &Prepared,
) -> Result<[u8; TOKEN_SIG_LEN], Fail> {
    let record = key.record();
    if &record != prepared.record() {
        return Err(Fail::no(
            "what was prepared is for another approval key. Nothing was signed",
        ));
    }
    let sig = key.sign(prepared)?;
    token_verify(&record, prepared.digest(), &sig).map_err(|_| {
        Fail::no(
            "the approver's signature does not verify under its own key record over what \
             was shown (a corrupted blob?): it is not used",
        )
    })?;
    Ok(sig)
}

/// An approver key in this Mac's Secure Enclave, from its key file.
pub struct EnclaveKey {
    /// Its name.
    pub name: String,
    file: KeyFile,
    access: k5enclave::Access,
    run: k5enclave::Runner,
}

impl EnclaveKey {
    /// Reads `<dir>/<name>.key` and judges it: the directory and the file as
    /// [`approver_dir`] and [`read_private`] say, the file as [`KeyFile::decode`] says,
    /// the access one this build signs with, and the key the Enclave restores from the
    /// blob the one the file names, with that access control (no prompt).
    pub fn open<P: Provider>(p: &P, dir: &Path, name: &str) -> Result<EnclaveKey, Fail> {
        let run = enclave_runner()?;
        approver_dir(dir, false)?;
        let path = dir.join(format!("{name}.key"));
        let file = KeyFile::decode(p, &read_private(&path)?)
            .map_err(|why| Fail::no(format!("{}: {why}. Nothing was signed", path.display())))?;
        let access = access_of(file.access)?;
        k5enclave::load(&run, &file.blob, &file.public, access)
            .map_err(|e| Fail::no(format!("{}: {e}. Nothing was signed", path.display())))?;
        Ok(EnclaveKey {
            name: name.to_string(),
            file,
            access,
            run,
        })
    }
}

impl ApprovalKey for EnclaveKey {
    fn record(&self) -> [u8; KEY_RECORD_LEN] {
        self.file.record
    }

    fn sign(&self, prepared: &Prepared) -> Result<[u8; TOKEN_SIG_LEN], Fail> {
        k5enclave::sign(
            &self.run,
            &self.file.blob,
            &self.file.public,
            self.access,
            prepared.reason(),
            prepared.digest(),
        )
        .map_err(|e| Fail::no(format!("approver {}: {e}", self.name)))
    }
}

/// This Mac's Enclave, as the program's [`KeySource`].
pub struct Enclave;

impl KeySource for Enclave {
    fn open(&self, dir: &Path, name: &str) -> Result<Box<dyn ApprovalKey>, Fail> {
        let p = k5p_crypto::Selected::at_start_up().provider;
        check_parents(dir)?;
        Ok(Box::new(EnclaveKey::open(&p, dir, name)?))
    }
}

// ---------------------------------------------------------------------------------------
// Where the Enclave operations run.

/// The hidden command this program runs itself as, as the user who ran sudo, for one
/// Enclave operation (k5-enclave's `asuser::serve`). In no usage text.
pub const HELPER_COMMAND: &str = "__enclave-helper";

/// Test only: the program the helper is run from. A test's own binary is no k5net, so a
/// test run as root names the k5net program built beside it.
#[cfg(all(target_os = "macos", feature = "dev-approver-test"))]
static HELPER_EXE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Test only: the helper is run from `exe` (the k5net program built with the test's
/// features). Once per process; a second, different program panics.
#[cfg(all(target_os = "macos", feature = "dev-approver-test"))]
pub fn set_helper_exe(exe: PathBuf) {
    let set = HELPER_EXE.get_or_init(|| exe.clone());
    assert_eq!(set, &exe, "the Enclave helper was named twice");
}

/// The program the helper is run from: this one.
#[cfg(target_os = "macos")]
fn helper_exe() -> Result<PathBuf, Fail> {
    #[cfg(feature = "dev-approver-test")]
    if let Some(p) = HELPER_EXE.get() {
        return Ok(p.clone());
    }
    std::env::current_exe().map_err(|e| {
        Fail::no(format!(
            "this program's own path, to run the Enclave helper: {e}. Nothing was done with \
             the Enclave"
        ))
    })
}

/// Where this program's Enclave operations run (k5-enclave's `asuser::run_as`): in this
/// process when it is not root; as root, in a child run as `SUDO_UID` and `SUDO_GID`,
/// who must be the user at this Mac's screen; anything else is refused, saying why.
/// Other systems: here (they have no Enclave, and every operation says so).
pub fn enclave_runner() -> Result<k5enclave::Runner, Fail> {
    #[cfg(target_os = "macos")]
    {
        let var = |n: &str| std::env::var_os(n).map(|v| v.to_string_lossy().into_owned());
        let (uid, gid) = (var("SUDO_UID"), var("SUDO_GID"));
        let run = k5enclave::asuser::run_as(
            k5net_io::process::euid(),
            uid.as_deref(),
            gid.as_deref(),
            crate::appsock::console_uid(),
        )
        .map_err(|e| Fail::no(format!("{e}. Nothing was done with the Enclave")))?;
        match run {
            k5enclave::asuser::RunAs::Here => Ok(k5enclave::Runner::Here),
            k5enclave::asuser::RunAs::User { uid, gid } => {
                Ok(k5enclave::Runner::Child(k5enclave::asuser::Child::new(
                    helper_exe()?,
                    vec![HELPER_COMMAND.to_string()],
                    uid,
                    gid,
                )))
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(k5enclave::Runner::Here)
    }
}

/// `k5net __enclave-helper`: one Enclave operation, read from standard input and
/// answered on standard output, as this process's (non-root) user. Its exit status.
pub fn helper_main() -> i32 {
    k5enclave::asuser::serve(
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
        k5net_io::process::euid(),
    )
}

/// The approver directory `--approver-dir` names, or [`DEFAULT_DIR`].
pub fn dir_of(o: &Opts) -> Result<PathBuf, Fail> {
    Ok(PathBuf::from(o.one("approver-dir")?.unwrap_or(DEFAULT_DIR)))
}

// ---------------------------------------------------------------------------------------
// The commands.

/// `k5net approver …`.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    let Some(what) = args.first() else {
        return Err(Fail::usage(USAGE));
    };
    let o = Opts::parse(
        &args[1..],
        &["name", "approver-dir", "config", "network-id", "unlock"],
        &["replace"],
    )?;
    if matches!(what.as_str(), "enroll" | "promote" | "show" | "check") {
        check_parents(&dir_of(&o)?)?;
    }
    match what.as_str() {
        "enroll" => {
            let name = o
                .one("name")?
                .ok_or_else(|| Fail::usage(format!("`approver enroll` needs --name\n{USAGE}")))?;
            if !o.words.is_empty() {
                return Err(Fail::usage(USAGE));
            }
            // The network a re-root will list the key in: typed (a Mac that is no member
            // yet), or this machine's configuration's when one is named.
            let network = match (o.one("network-id")?, o.one("config")?) {
                (Some(text), _) => Some(hex::decode::<32>(text).ok_or_else(|| {
                    Fail::usage("--network-id is the network's id, 64 hex digits")
                })?),
                (None, Some(conf)) => {
                    let cfg = load_config(Path::new(conf))?;
                    (cfg.network_id != [0; 32]).then_some(cfg.network_id)
                }
                (None, None) => None,
            };
            let access = unlock_of(o.one("unlock")?)?;
            enroll_for(
                &p,
                &dir_of(&o)?,
                name,
                o.has("replace"),
                access,
                network,
                out,
            )
        }
        "promote" => {
            let [name] = &o.words[..] else {
                return Err(Fail::usage(USAGE));
            };
            let cfg = load_config(&o.config()?)?;
            let machine = own_machine(&p, &cfg)?;
            promote(&p, &dir_of(&o)?, name, &machine, out)
        }
        "show" => {
            let [name] = &o.words[..] else {
                return Err(Fail::usage(USAGE));
            };
            let key = EnclaveKey::open(&p, &dir_of(&o)?, name)?;
            let _ = writeln!(
                out,
                "approver {name}: key {}\nenrolment fingerprint {}\n{}\nthe Enclave restored it \
                 from its blob with the same public key and access control (nothing was signed)",
                hex::encode(&key.file.record),
                fingerprint(&p, &key.file.record),
                unlock_line(key.file.access)
            );
            Ok(())
        }
        "check" => {
            let [name] = &o.words[..] else {
                return Err(Fail::usage(USAGE));
            };
            let key = EnclaveKey::open(&p, &dir_of(&o)?, name)?;
            let _ = writeln!(out, "approver {name}: {}", unlock_line(key.file.access));
            check(&p, &key, out)
        }
        "help" | "--help" | "-h" => {
            let _ = writeln!(out, "{USAGE}");
            Ok(())
        }
        other => Err(Fail::usage(format!("unknown `approver {other}`\n{USAGE}"))),
    }
}

/// `enroll`: a new key in the Enclave with `access`, judged by a load before anything is
/// written; then its key file and its record, each new and 0600. With `replace`, the
/// approver must have a key already, and the new one is written beside it as
/// `<name>.new.key` and `<name>.new.record`.
pub fn enroll<P: Provider>(
    p: &P,
    dir: &Path,
    name: &str,
    replace: bool,
    access: k5enclave::Access,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    enroll_for(p, dir, name, replace, access, None, out)
}

/// [`enroll`], its enrolment fingerprint under `network` (control §1, draft 117): the
/// network's id for a key a re-root will list (`--network-id`, or this machine's
/// configuration when it is a member), or `None` for a network's birth (32 zero bytes),
/// which the screen then says.
pub fn enroll_for<P: Provider>(
    p: &P,
    dir: &Path,
    name: &str,
    replace: bool,
    access: k5enclave::Access,
    network: Option<[u8; 32]>,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    if state_name(name).is_none() {
        return Err(Fail::usage(
            "an approver's name is 1 to 32 of a-z, 0-9 and -",
        ));
    }
    let run = enclave_runner()?;
    approver_dir(dir, true)?;
    let stem = if replace {
        if fs::symlink_metadata(dir.join(format!("{name}.key"))).is_err() {
            return Err(Fail::no(format!(
                "approver {name} has no key in {} to replace (enroll without --replace)",
                dir.display()
            )));
        }
        format!("{name}.new")
    } else {
        name.to_string()
    };
    for f in [format!("{stem}.key"), format!("{stem}.record")] {
        if fs::symlink_metadata(dir.join(&f)).is_ok() {
            return Err(Fail::no(format!(
                "{} exists: an approver key is never written over{}",
                dir.join(&f).display(),
                if replace {
                    " (a replacement waits for `promote`, or is deleted by hand)"
                } else {
                    " (a new key for this approver is `enroll --replace`)"
                }
            )));
        }
    }
    let made = k5enclave::enroll(&run, access).map_err(|e| Fail::no(e.to_string()))?;
    let record = k5enclave::der::key_record(&made.public)
        .map_err(|e| Fail::no(format!("the Enclave's public key: {e:?}")))?;
    k5enclave::load(&run, &made.blob, &made.public, access).map_err(|e| {
        Fail::no(format!(
            "the key just made does not load back as itself: {e}. Nothing was written"
        ))
    })?;
    let file = KeyFile {
        access: access_byte(access),
        record,
        public: made.public,
        blob: made.blob,
    };
    write_private_new(dir, &format!("{stem}.key"), &file.encode(p))?;
    if let Err(f) = write_private_new(
        dir,
        &format!("{stem}.record"),
        record_text(name, &record, access_byte(access)).as_bytes(),
    ) {
        let _ = fs::remove_file(dir.join(format!("{stem}.key")));
        return Err(f);
    }
    let shown_fp = match &network {
        Some(id) => format!(
            "enrolment fingerprint {}\n(under network {}: type it, from this screen, into the \
             re-root's plan on the machine that builds it: its `approver add` line)",
            super::key_fp_under(p, id, &record),
            hex::encode(id)
        ),
        None => format!(
            "enrolment fingerprint {}\n(for a network's BIRTH: type it, from this screen, where \
             the network is made: its `approver` line. For a running network, the fingerprint \
             is under its id: `k5net approver enroll ... --network-id <id>`)",
            fingerprint(p, &record)
        ),
    };
    let _ = write!(
        out,
        "approver {name}: a new key made in this Mac's Secure Enclave (never exportable; every \
         signature needs the unlock below)\nkey {}\n{}\n{shown_fp}\n\
         written (mode 0600): {}, {} (the public record)\n",
        hex::encode(&record),
        unlock_line(access_byte(access)),
        dir.join(format!("{stem}.key")).display(),
        dir.join(format!("{stem}.record")).display(),
    );
    if replace {
        let _ = writeln!(
            out,
            "the old key stays in use. Next: a re-root that lists this new key and drops the \
             old one (control §5.6: `k5net reroot build`, its plan's `approver add` and \
             `approver drop` lines); once this machine's roster lists the new key, `k5net \
             approver promote {name}`"
        );
    } else {
        let _ = writeln!(
            out,
            "carry {} to the machine that makes the network, and name it there in the \
             network's configuration (`approver <file>`)",
            dir.join(format!("{stem}.record")).display()
        );
    }
    Ok(())
}

/// `check` (RUN-SHEET R0): the longest prompt, shown on the screen first, then Touch ID,
/// then the signature checked under the key's record. What it signs no network accepts.
pub fn check<P: Provider>(p: &P, key: &dyn ApprovalKey, out: &mut dyn Write) -> Result<(), Fail> {
    let mut nonce = [0u8; 16];
    crate::random::os_random(&mut nonce).map_err(|e| Fail::no(format!("the generator: {e}")))?;
    let prepared = Prepared::check(p, &key.record(), &nonce);
    let _ = writeln!(
        out,
        "the Touch ID prompt will say, whole ({} characters):\n{}",
        prepared.reason().chars().count(),
        prepared.reason()
    );
    let _ = out.flush();
    approve_with(key, &prepared)?;
    let _ = writeln!(
        out,
        "signed after Touch ID and checked under the key's record; what was signed is no \
         network's (nothing to send)"
    );
    Ok(())
}

/// `promote`: once `machine`'s roster (this machine's own) lists the new key, the new key
/// file and record are renamed over the old ones, each in one atomic `rename`, the key
/// first. The key is named by the fingerprint it is listed under: under the network's id,
/// as a re-root lists it ([`super::listed_key_fp`]).
pub fn promote<P: Provider>(
    p: &P,
    dir: &Path,
    name: &str,
    machine: &Machine,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    approver_dir(dir, false)?;
    let new_path = dir.join(format!("{name}.new.key"));
    let new = KeyFile::decode(p, &read_private(&new_path)?)
        .map_err(|why| Fail::no(format!("{}: {why}", new_path.display())))?;
    // The fingerprint the key is listed under: a key a re-root lists keeps the one under
    // the network's id for its life (and one not listed yet will be listed so).
    let shown = super::listed_key_fp(p, machine.log(), &new.record);
    if !machine.log().state().admin.contains(&new.record) {
        return Err(Fail::no(format!(
            "this machine's roster does not list the new key {shown} yet: promote it only \
             after the re-root that lists it (the old key stays in use). Nothing was changed"
        )));
    }
    promote_files(dir, name)?;
    let _ = writeln!(
        out,
        "approver {name}: the new key {shown} is in use; the old key file is gone"
    );
    Ok(())
}

/// The renames of [`promote`]: `<name>.new.key` over `<name>.key`, then the record.
pub fn promote_files(dir: &Path, name: &str) -> Result<(), Fail> {
    for ext in ["key", "record"] {
        let from = dir.join(format!("{name}.new.{ext}"));
        let to = dir.join(format!("{name}.{ext}"));
        read_private(&from)?;
        fs::rename(&from, &to)
            .map_err(|e| Fail::no(format!("{} to {}: {e}", from.display(), to.display())))?;
        sync_dir(dir)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use k5control::entry::SignedEntry;
    use k5control::sig::HybridSecret;
    use k5control::state::{ApprovalPolicy, Header, Hub, Member};
    use p256::ecdsa::signature::hazmat::PrehashSigner as _;

    const P: k5p_crypto::RustCrypto = k5p_crypto::RustCrypto;

    pub(crate) fn scratch(name: &str) -> PathBuf {
        let mut n = [0u8; 4];
        crate::random::os_random(&mut n).unwrap();
        let d = std::env::temp_dir().join(format!("k5approver-{name}-{}", hex::encode(&n)));
        fs::create_dir_all(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    /// The Enclave tests' runner. Not root: the operations run here, and
    /// [`enclave_runner`] must say so. Root (the macOS run under sudo): the helper is the
    /// k5net program `K5NET_TEST_HELPER` names (scripts/enclave-root-run.sh sets it for
    /// binaries built elsewhere), else the one built beside this test binary (`cargo
    /// test --no-run` builds it, with the same features); and [`enclave_runner`] must give
    /// a child run as the sudo user, who answers with that uid. Anything else fails here,
    /// loudly.
    #[cfg(all(target_os = "macos", feature = "dev-approver-test"))]
    pub(crate) fn enclave_for_tests() -> k5enclave::Runner {
        let euid = k5net_io::process::euid();
        if euid != 0 {
            let run = enclave_runner().expect("not root: here");
            assert_eq!(run, k5enclave::Runner::Here, "not root, yet not here");
            return run;
        }
        let k5net = match std::env::var_os("K5NET_TEST_HELPER") {
            Some(p) => PathBuf::from(p),
            None => std::env::current_exe()
                .expect("this test's path")
                .parent()
                .and_then(Path::parent)
                .map(|d| d.join("k5net"))
                .expect("the build directory"),
        };
        assert!(
            k5net.is_file(),
            "as root the Enclave helper is {}: build it first (cargo test --no-run)",
            k5net.display()
        );
        set_helper_exe(k5net);
        let run = enclave_runner().unwrap_or_else(|f| panic!("as root: {}", f.msg));
        let k5enclave::Runner::Child(child) = &run else {
            panic!("as root, the Enclave work runs here: {run:?}");
        };
        let (uid, _) = child.user().expect("a child of the sudo user");
        assert_ne!(uid, 0);
        assert_eq!(
            run.whoami(euid),
            Ok(uid),
            "the helper runs as the sudo user"
        );
        run
    }

    /// A software P-256 approval key standing in for an approver Mac (tests only):
    /// signs a [`Prepared`]'s digest, `s` put in the lower half. `lie` signs another
    /// digest than the one prepared.
    pub(crate) struct SoftKey {
        key: p256::ecdsa::SigningKey,
        pub(crate) lie: bool,
        pub(crate) signed: std::cell::Cell<usize>,
    }

    impl SoftKey {
        pub(crate) fn new(n: u8) -> SoftKey {
            SoftKey {
                key: p256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap(),
                lie: false,
                signed: std::cell::Cell::new(0),
            }
        }
    }

    impl ApprovalKey for SoftKey {
        fn record(&self) -> [u8; KEY_RECORD_LEN] {
            let mut r = [0u8; KEY_RECORD_LEN];
            r[0] = 2;
            r[1..].copy_from_slice(self.key.verifying_key().to_sec1_point(true).as_bytes());
            r
        }

        fn sign(&self, prepared: &Prepared) -> Result<[u8; TOKEN_SIG_LEN], Fail> {
            let mut digest = *prepared.digest();
            if self.lie {
                digest[0] ^= 1;
            }
            let s: p256::ecdsa::Signature = self.key.sign_prehash(&digest).unwrap();
            self.signed.set(self.signed.get() + 1);
            let mut out = [0u8; TOKEN_SIG_LEN];
            out.copy_from_slice(&s.normalize_s().to_bytes());
            Ok(out)
        }
    }

    fn member(n: u8, name: &str, role: u8, v4: [u8; 4]) -> Member {
        let d = HybridSecret::from_seed(&P, &[n; 32]).unwrap();
        let mut nm = [0u8; 32];
        nm[..name.len()].copy_from_slice(name.as_bytes());
        let mut v6 = [0u8; 16];
        v6[..6].copy_from_slice(&[0x20, 0x01, 0, 0x02, 0, 0]);
        v6[7] = n;
        v6[15] = 1;
        Member {
            peer_id: k5control::state::peer_id(&P, d.public()),
            name: nm,
            role,
            v4,
            v6,
            device: d.public().clone(),
            s: [n; 32],
            ek_s: Box::new([n; k5p_crypto::KEM_EK_LEN]),
            counter: 0,
            suites: 2,
        }
    }

    impl SoftKey {
        pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> [u8; TOKEN_SIG_LEN] {
            let s: p256::ecdsa::Signature = self.key.sign_prehash(digest).unwrap();
            let mut out = [0u8; TOKEN_SIG_LEN];
            out.copy_from_slice(&s.normalize_s().to_bytes());
            out
        }
    }

    /// A network of `keys` as its approval keys (routine 2), a hub, an admin member and
    /// the signer's member, and the machine that holds its entry 0, approved by every
    /// key and co-signed (a machine judges its entry 0 whole at start).
    pub(crate) fn network(keys: &[&SoftKey]) -> (State, Machine) {
        let records: Vec<[u8; KEY_RECORD_LEN]> = keys.iter().map(|k| k.record()).collect();
        network_signed(&records, |r, digest| {
            keys.iter()
                .find(|k| &k.record() == r)
                .unwrap()
                .sign_digest(digest)
        })
    }

    /// [`network`] with `records` as its approval keys, each approval made by `sign`
    /// (the record's key over the digest): token key files' for a test network.
    pub(crate) fn network_signed(
        records: &[[u8; KEY_RECORD_LEN]],
        sign: impl Fn(&[u8; KEY_RECORD_LEN], &[u8; 32]) -> [u8; TOKEN_SIG_LEN],
    ) -> (State, Machine) {
        let st = state(records);
        let body = super::super::network::birth_body(&P, &st);
        let digest = body.approval_digest(&P);
        let approvals = st
            .admin
            .iter()
            .enumerate()
            .map(|(i, r)| k5control::entry::Approval::Indexed(i as u8, sign(r, &digest)))
            .collect();
        let mut e = SignedEntry {
            body,
            approvals,
            device_sig: None,
            cosign: None,
        };
        let signer = HybridSecret::from_seed(&P, &[0x43; 32]).unwrap();
        e.cosign = Some(
            signer
                .sign(
                    b"k5r cosign",
                    &e.cosign_object(),
                    k5control::sig::Rnd::fresh(&mut super::super::Os),
                )
                .unwrap(),
        );
        let m = Machine::start(&P, vec![e], None).expect("a machine");
        (st, m)
    }

    /// The state of [`network`] with `records` as its approval keys.
    pub(crate) fn state(records: &[[u8; KEY_RECORD_LEN]]) -> State {
        let hub_key = HybridSecret::from_seed(&P, &[0x40; 32]).unwrap();
        let mut admin = records.to_vec();
        admin.sort();
        let mut members = vec![
            member(0x41, "alpha", 1, [198, 18, 0, 21]),
            member(0x42, "sig", 5, [198, 18, 0, 23]),
        ];
        members.sort_by_key(|m| m.peer_id);
        let st = State {
            header: Header {
                v4_net: [198, 18, 0, 0],
                v4_len: 24,
                v6_prefix: [0x20, 0x01, 0, 0x02, 0, 0],
            },
            admin,
            policy: ApprovalPolicy {
                routine_need: 2,
                remove_need: 1,
                hold_one: 86_400,
                hold_with_recovery: 0,
                hold_recovery_alone: 0,
            },
            signer_gen: 1,
            signer: HybridSecret::from_seed(&P, &[0x43; 32])
                .unwrap()
                .public()
                .clone(),
            standby: HybridSecret::from_seed(&P, &[0x44; 32])
                .unwrap()
                .public()
                .clone(),
            members,
            hubs: vec![Hub {
                peer_id: k5control::state::peer_id(&P, hub_key.public()),
                device: hub_key.public().clone(),
                s: [0x40; 32],
                ek_s: Box::new([0x40; k5p_crypto::KEM_EK_LEN]),
                counter: 0,
                suites: 2,
                addr4: [192, 0, 2, 1],
                port4: 5000,
                addr6: [0; 16],
                port6: 0,
            }],
            leases: super::super::network::DEFAULT_LEASES,
            removed: Vec::new(),
            lifted: Vec::new(),
            rules: Vec::new(),
        };
        st.well_formed(&P).expect("a well-formed test state");
        st
    }

    fn leases_body(m: &Machine, laptop: u32) -> Body {
        let mut new = m.log().state().leases;
        new[3] = laptop;
        super::super::approve::body_on_head(&P, m, &Change::SetLeases(new)).unwrap()
    }

    #[test]
    fn a_key_file_reads_back_and_a_swapped_blob_is_refused() {
        let a = KeyFile {
            access: ACCESS_TOUCH_ID,
            record: SoftKey::new(7).record(),
            public: {
                let k = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
                k.verifying_key()
                    .to_sec1_point(false)
                    .as_bytes()
                    .try_into()
                    .unwrap()
            },
            blob: vec![0xa1; 311],
        };
        let bytes = a.encode(&P);
        assert_eq!(KeyFile::decode(&P, &bytes).unwrap(), a);
        // Another key file's blob put in its place: the hash it is paired with refuses it.
        let mut swapped = bytes.clone();
        let n = swapped.len();
        swapped[n - 311..].copy_from_slice(&[0xb2; 311]);
        let why = KeyFile::decode(&P, &swapped).unwrap_err();
        assert!(why.contains("not the one the file pairs"), "{why}");
        // A record that is not the public key's.
        let mut b = a.clone();
        b.record = SoftKey::new(8).record();
        let why = KeyFile::decode(&P, &b.encode(&P)).unwrap_err();
        assert!(why.contains("not its public key's"), "{why}");
        // A cut file, another version.
        assert!(KeyFile::decode(&P, &bytes[..bytes.len() - 1]).is_err());
        let mut v = bytes.clone();
        v[8] = 2;
        assert!(KeyFile::decode(&P, &v).is_err());
    }

    #[test]
    fn the_directory_and_files_are_the_owners_alone() {
        let d = scratch("dir");
        let dir = d.join("approver");
        approver_dir(&dir, true).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        write_private_new(&dir, "a.key", b"one").unwrap();
        assert_eq!(
            fs::metadata(dir.join("a.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(read_private(&dir.join("a.key")).unwrap(), b"one");
        // Never over a file that is there.
        let again = write_private_new(&dir, "a.key", b"two").unwrap_err();
        assert!(again.msg.contains("never written over"), "{}", again.msg);
        assert_eq!(read_private(&dir.join("a.key")).unwrap(), b"one");
        // Never through a link, for writing or reading.
        std::os::unix::fs::symlink(dir.join("a.key"), dir.join("b.key")).unwrap();
        assert!(write_private_new(&dir, "b.key", b"x").is_err());
        assert!(read_private(&dir.join("b.key")).is_err());
        // Another mode is refused.
        fs::set_permissions(dir.join("a.key"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            read_private(&dir.join("a.key"))
                .unwrap_err()
                .msg
                .contains("0600")
        );
        // A directory others can write, or a link to one, is refused.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(approver_dir(&dir, false).unwrap_err().msg.contains("0700"));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&dir, d.join("link")).unwrap();
        assert!(approver_dir(&d.join("link"), false).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn promote_renames_the_new_key_over_the_old() {
        let d = scratch("promote");
        write_private_new(&d, "alice.key", b"old key").unwrap();
        write_private_new(&d, "alice.record", b"old record").unwrap();
        // Nothing to promote: refused, the old key kept.
        assert!(promote_files(&d, "alice").is_err());
        assert_eq!(read_private(&d.join("alice.key")).unwrap(), b"old key");
        write_private_new(&d, "alice.new.key", b"new key").unwrap();
        write_private_new(&d, "alice.new.record", b"new record").unwrap();
        promote_files(&d, "alice").unwrap();
        assert_eq!(read_private(&d.join("alice.key")).unwrap(), b"new key");
        assert_eq!(
            read_private(&d.join("alice.record")).unwrap(),
            b"new record"
        );
        assert!(!d.join("alice.new.key").exists() && !d.join("alice.new.record").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn promote_waits_for_the_roster_to_list_the_new_key() {
        let d = scratch("promote-roster");
        let (old, two, new) = (SoftKey::new(1), SoftKey::new(2), SoftKey::new(3));
        let (_, mut m) = network(&[&old, &two]);
        let network_id = m.log().network_id();
        let k = p256::ecdsa::SigningKey::from_slice(&[3; 32]).unwrap();
        let file = KeyFile {
            access: ACCESS_TOUCH_ID,
            record: new.record(),
            public: k
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .try_into()
                .unwrap(),
            blob: vec![9; 311],
        };
        write_private_new(&d, "alice.key", b"old").unwrap();
        write_private_new(&d, "alice.new.key", &file.encode(&P)).unwrap();
        write_private_new(&d, "alice.new.record", b"rec").unwrap();
        let under_network = super::super::key_fp_under(&P, &network_id, &new.record());
        let birth = super::super::key_fp(&P, &new.record());
        let mut out = Vec::new();
        let why = promote(&P, &d, "alice", &m, &mut out).unwrap_err();
        assert!(why.msg.contains("does not list the new key"), "{}", why.msg);
        assert!(why.msg.contains(&under_network), "{}", why.msg);
        assert_eq!(read_private(&d.join("alice.key")).unwrap(), b"old");
        // The re-root that lists the new key in place of the old, by both approvers.
        let edits = [
            super::super::reroot::Edit::DropKey(old.record()),
            super::super::reroot::Edit::AddKey(new.record()),
        ];
        let body = super::super::reroot::build(&P, &m, &edits, 1000, false, 1).unwrap();
        let digest = body.approval_digest(&P);
        let mut approvals: Vec<k5control::entry::Approval> = [&old, &two]
            .iter()
            .map(|k| k5control::entry::Approval::Keyed(k.record(), k.sign_digest(&digest)))
            .collect();
        approvals.sort_by_key(|a| match a {
            k5control::entry::Approval::Keyed(r, _) => *r,
            k5control::entry::Approval::Indexed(..) => [0xff; KEY_RECORD_LEN],
        });
        let mut e = SignedEntry {
            body,
            approvals,
            device_sig: None,
            cosign: None,
        };
        e.cosign = Some(
            HybridSecret::from_seed(&P, &[0x43; 32])
                .unwrap()
                .sign(
                    b"k5r cosign",
                    &e.cosign_object(),
                    k5control::sig::Rnd::fresh(&mut super::super::Os),
                )
                .unwrap(),
        );
        let did = m.give(&P, &e.encode());
        assert!(
            matches!(did.as_slice(), [k5roster::reroot::Did::Apply(_), ..]),
            "{did:?}"
        );
        let mut out = Vec::new();
        promote(&P, &d, "alice", &m, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(&under_network), "{out}");
        assert!(!out.contains(&birth), "the birth's fingerprint: {out}");
        assert_eq!(read_private(&d.join("alice.key")).unwrap(), file.encode(&P));
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(not(feature = "dev-approver-test"))]
    #[test]
    fn a_build_without_the_test_feature_refuses_a_test_key() {
        assert_eq!(
            access_of(ACCESS_TOUCH_ID).unwrap(),
            k5enclave::Access::TouchId
        );
        for b in [ACCESS_TEST_PRIVATE_KEY_USE, ACCESS_TEST_USER_PRESENCE] {
            let why = access_of(b).unwrap_err();
            assert!(why.msg.contains("made for the tests"), "{}", why.msg);
        }
        assert!(access_of(4).is_err());
    }

    /// `--unlock`: Touch ID or the password when none is given (the owner's ruling, plan
    /// log 1498 and 1500), Touch ID alone for `touch-id`, and any other word a usage
    /// error. Each real access has its byte in every build, and reads back as itself.
    #[test]
    fn the_unlock_is_touch_id_or_password_by_default() {
        assert_eq!(
            unlock_of(None).unwrap(),
            k5enclave::Access::TouchIdOrPassword
        );
        assert_eq!(
            unlock_of(Some("touch-id-or-password")).unwrap(),
            k5enclave::Access::TouchIdOrPassword
        );
        assert_eq!(
            unlock_of(Some("touch-id")).unwrap(),
            k5enclave::Access::TouchId
        );
        for bad in ["password", "Touch-ID", "touch_id", ""] {
            let why = unlock_of(Some(bad)).unwrap_err();
            assert_eq!(why.code, 2, "{bad:?}");
            assert!(why.msg.contains("touch-id-or-password"), "{}", why.msg);
        }
        assert_eq!(ACCESS_TOUCH_ID, 0);
        assert_eq!(ACCESS_TOUCH_ID_OR_PASSWORD, 3);
        for a in [
            k5enclave::Access::TouchId,
            k5enclave::Access::TouchIdOrPassword,
        ] {
            assert_eq!(access_of(access_byte(a)).unwrap(), a);
            assert_eq!(
                access_byte(a),
                a.byte(),
                "the key file's byte is the frame's"
            );
        }
        assert!(unlock_line(ACCESS_TOUCH_ID).starts_with("unlock touch-id ("));
        assert!(unlock_line(ACCESS_TOUCH_ID).contains("no password"));
        assert!(
            unlock_line(ACCESS_TOUCH_ID_OR_PASSWORD).starts_with("unlock touch-id-or-password (")
        );
        assert!(unlock_line(ACCESS_TOUCH_ID_OR_PASSWORD).contains("login password"));
    }

    /// The record says how its key unlocks: written as an `unlock` line, read back; a
    /// record with none (written before the choice) reads as Touch ID alone; a word no
    /// build knows, or a second `unlock` line, is refused.
    #[test]
    fn the_record_says_how_its_key_unlocks() {
        let d = scratch("record-unlock");
        let key = SoftKey::new(5).record();
        let write = |f: &str, text: &str| {
            let path = d.join(f);
            fs::write(&path, text).unwrap();
            path
        };
        for (access, word) in [
            (ACCESS_TOUCH_ID_OR_PASSWORD, "touch-id-or-password"),
            (ACCESS_TOUCH_ID, "touch-id"),
        ] {
            let text = record_text("alice", &key, access);
            assert!(text.ends_with(&format!("unlock {word}\n")), "{text}");
            let r = read_record(&write("a.record", &text)).unwrap();
            assert_eq!(
                r,
                ApproverRecord {
                    name: "alice".into(),
                    key,
                    unlock: access
                }
            );
            assert_eq!(
                read_record_file(&d.join("a.record")).unwrap(),
                ("alice".to_string(), key)
            );
        }
        let old = format!(
            "k5net approver record\nname bob\nkey {}\n",
            hex::encode(&key)
        );
        assert_eq!(
            read_record(&write("old.record", &old)).unwrap().unlock,
            ACCESS_TOUCH_ID,
            "a record with no unlock line is Touch ID alone"
        );
        let why = read_record(&write("bad.record", &format!("{old}unlock face-id\n"))).unwrap_err();
        assert!(why.msg.contains("unlock \"face-id\""), "{}", why.msg);
        let twice = format!("{old}unlock touch-id\nunlock touch-id-or-password\n");
        assert!(read_record(&write("twice.record", &twice)).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    /// A suspension's prompt (control §1, §7): which machine, by its name and short id,
    /// that it is at once, what undoing it takes and which approval of how many this is;
    /// and it is made from the notice's own bytes, whose digest is signed. A notice this
    /// machine would not act on is never offered.
    #[test]
    fn a_suspension_says_which_machine_and_what_undoing_takes() {
        let (a, b) = (SoftKey::new(1), SoftKey::new(2));
        let (st, m) = network(&[&a, &b]);
        let id_of = |role: u8| st.members.iter().find(|x| x.role == role).unwrap().peer_id;
        let notice = |peer_id: [u8; 16], epoch: u64| Notice {
            network_id: m.log().network_id(),
            notice_id: [9; 8],
            peer_id,
            epoch,
            approvals: Vec::new(),
        };
        let alpha = notice(id_of(1), 0);
        let (prepared, _) = Prepared::notice(&P, &m, &alpha.signed_part(), &a.record(), 0).unwrap();
        assert_eq!(prepared.digest(), &alpha.digest(&P));
        for want in [
            format!("CUT OFF alpha (admin, peer {}) from", short(&alpha.peer_id)),
            "AT ONCE".into(),
            "Undoing it takes two approvals and the signer".into(),
            "Approval 1 of 1; notice 0909090909090909, epoch 0".into(),
            "does not take its approval key away".into(),
        ] {
            assert!(
                prepared.reason().contains(&want),
                "{want}: {}",
                prepared.reason()
            );
        }
        for (peer, what) in [
            (id_of(5), "the SIGNER's machine"),
            (st.hubs[0].peer_id, "a HUB"),
        ] {
            let n = notice(peer, 0);
            let (prepared, _) = Prepared::notice(&P, &m, &n.signed_part(), &a.record(), 1).unwrap();
            let r = prepared.reason();
            assert!(r.contains(what) && r.contains("Approval 2 of 2"), "{r}");
        }
        for bad in [notice([7; 16], 0), notice(id_of(1), 3)] {
            let r = Prepared::notice(&P, &m, &bad.signed_part(), &a.record(), 0);
            assert!(matches!(r, Err(Refused::Notice(_))), "{r:?}");
        }
        let stranger = SoftKey::new(3);
        assert!(
            Prepared::notice(&P, &m, &alpha.signed_part(), &stranger.record(), 0).is_err(),
            "a key the network does not list"
        );
    }

    /// What is signed and what is shown come from the same bytes: the prompt names
    /// every field the change sets, the digest is the body's own, and a body whose
    /// fields differ from the bytes its `state_hash` covers is never prepared.
    #[test]
    fn the_prompt_and_the_digest_come_from_the_same_bytes() {
        let (a, b) = (SoftKey::new(1), SoftKey::new(2));
        let (_, m) = network(&[&a, &b]);
        let body = leases_body(&m, 600);
        let (prepared, shown) = Prepared::entry(&P, &m, &body.encode(), &a.record()).unwrap();
        assert_eq!(prepared.digest(), &body.approval_digest(&P));
        assert_eq!(prepared.digest(), &shown.digest);
        assert!(
            prepared
                .reason()
                .contains("SETS leases: laptop 900 s → 600 s"),
            "{}",
            prepared.reason()
        );
        assert!(
            prepared
                .reason()
                .contains(&short(&body.entry_id(&P)).to_string()),
            "{}",
            prepared.reason()
        );
        // Another value: another prompt AND another digest, each the body's own.
        let other = leases_body(&m, 700);
        let (p2, _) = Prepared::entry(&P, &m, &other.encode(), &a.record()).unwrap();
        assert!(
            p2.reason().contains("laptop 900 s → 700 s"),
            "{}",
            p2.reason()
        );
        assert_eq!(p2.digest(), &other.approval_digest(&P));
        assert_ne!(p2.digest(), prepared.digest());
        // The 600 s change with the 700 s body's state_hash: the fields shown would not be
        // the outcome signed, so nothing is prepared.
        let mut mixed = body.clone();
        mixed.state_hash = other.state_hash;
        assert!(matches!(
            Prepared::entry(&P, &m, &mixed.encode(), &a.record()),
            Err(Refused::StateHash)
        ));
        // A key that signs another digest than the one prepared is never used.
        let mut liar = SoftKey::new(1);
        liar.lie = true;
        let why = approve_with(&liar, &prepared).unwrap_err();
        assert!(why.msg.contains("does not verify"), "{}", why.msg);
        // An honest one: its signature verifies over the body shown.
        let sig = approve_with(&a, &prepared).unwrap();
        token_verify(&a.record(), &body.approval_digest(&P), &sig).unwrap();
        // Prepared for one key, never signed by another.
        assert!(approve_with(&b, &prepared).is_err());
    }

    /// An approval a `.partial` carries is checked before anything is shown: by a token
    /// of the list at its index, over THIS body, not this approver's own, fewer than the
    /// change needs. A forged one, or one made over another body, is refused.
    #[test]
    fn a_carried_approval_is_checked_over_this_body() {
        use super::super::approve::judge_carried;
        use k5control::entry::Approval;
        let (a, b) = (SoftKey::new(1), SoftKey::new(2));
        let (st, m) = network(&[&a, &b]);
        let body = leases_body(&m, 600);
        let d = body.approval_digest(&P);
        let ia = st.admin.iter().position(|r| r == &a.record()).unwrap() as u8;
        let good = a.sign_digest(&d);
        assert_eq!(
            judge_carried(
                &[Approval::Indexed(ia, good)],
                &st.admin,
                &d,
                2,
                &b.record()
            )
            .unwrap(),
            vec![usize::from(ia)]
        );
        let mut forged = good;
        forged[3] ^= 1;
        let other = a.sign_digest(&leases_body(&m, 700).approval_digest(&P));
        for sig in [forged, other] {
            let why = judge_carried(&[Approval::Indexed(ia, sig)], &st.admin, &d, 2, &b.record())
                .unwrap_err();
            assert!(
                why.msg.contains("does not verify over this body"),
                "{}",
                why.msg
            );
        }
        // Its own approval, all it needs already, a place that holds no key.
        let own = judge_carried(
            &[Approval::Indexed(ia, good)],
            &st.admin,
            &d,
            2,
            &a.record(),
        )
        .unwrap_err();
        assert!(own.msg.contains("own approval already"), "{}", own.msg);
        let full = judge_carried(
            &[Approval::Indexed(ia, good)],
            &st.admin,
            &d,
            1,
            &b.record(),
        )
        .unwrap_err();
        assert!(full.msg.contains("nothing is left to sign"), "{}", full.msg);
        assert!(
            judge_carried(&[Approval::Indexed(5, good)], &st.admin, &d, 2, &b.record()).is_err()
        );
    }

    /// Entry 0's screen and prompt cover what is signed (control §1 L45-L47): a body that
    /// differs only in one access rule, only in the standby key, or only in one member's
    /// static key `S` shows a different screen AND a different prompt.
    #[test]
    fn a_birth_differing_in_a_rule_the_standby_or_a_members_s_is_shown_differently() {
        let (a, b) = (SoftKey::new(1), SoftKey::new(2));
        let ssh = k5control::state::Rule {
            from_kind: 0,
            from: [0; 16],
            to_kind: 0,
            to: [0; 16],
            proto: 6,
            port_lo: 22,
            port_hi: 22,
        };
        let mut base = state(&[a.record(), b.record()]);
        base.rules = vec![ssh];
        let shown = |st: &State| {
            let body = super::super::network::birth_body(&P, st);
            let (prep, _) = Prepared::birth(&P, &body.encode(), &a.record()).unwrap();
            let screen = super::super::network::describe(
                &P,
                "lab",
                &body.entry_id(&P),
                st,
                Some(&a.record()),
            );
            (screen, prep.reason().to_string())
        };
        let (screen0, prompt0) = shown(&base);
        assert!(screen0.contains("THIS DEVICE"), "{screen0}");
        assert!(
            screen0.contains("by the recovery key alone not allowed"),
            "{screen0}"
        );
        assert!(prompt0.chars().count() <= MAX_PROMPT);
        // The same number of rules, one port different.
        let mut rule = base.clone();
        rule.rules[0].port_lo = 23;
        rule.rules[0].port_hi = 23;
        let mut standby = base.clone();
        standby.standby = HybridSecret::from_seed(&P, &[0x46; 32])
            .unwrap()
            .public()
            .clone();
        let mut s = base.clone();
        s.members[0].s = [0x77; 32];
        for (what, st) in [
            ("a rule", rule),
            ("the standby key", standby),
            ("a member's S", s),
        ] {
            st.well_formed(&P).expect("well formed");
            let (screen, prompt) = shown(&st);
            // Beside the network's id (it changes with any byte), the words differ too.
            let id0 = hex::encode(&super::super::network::birth_body(&P, &base).entry_id(&P));
            let id = hex::encode(&super::super::network::birth_body(&P, &st).entry_id(&P));
            assert_ne!(
                screen.replace(&id, ""),
                screen0.replace(&id0, ""),
                "{what}: the same screen"
            );
            assert_ne!(
                prompt.replace(&id, ""),
                prompt0.replace(&id0, ""),
                "{what}: the same prompt"
            );
        }
    }

    /// An add whose member differs only in `S` is shown differently (its record's
    /// fingerprint); a hub change names the record before and after and each field.
    #[test]
    fn an_add_differing_only_in_s_and_a_hub_change_are_shown_in_full() {
        let (a, b) = (SoftKey::new(1), SoftKey::new(2));
        let (st, m) = network(&[&a, &b]);
        let guest = member(0x45, "guest", 2, [198, 18, 0, 77]);
        let mut other = guest.clone();
        other.s = [0x78; 32];
        let prompt = |g: &k5control::state::Member| {
            let body = super::super::approve::body_on_head(
                &P,
                &m,
                &Change::AddMember(Box::new(g.clone())),
            )
            .unwrap();
            let (prep, shown) = Prepared::entry(&P, &m, &body.encode(), &a.record()).unwrap();
            let screen = super::super::approve::line_text(&P, &m, &shown.lines[0]);
            (
                prep.reason().replace(&hex::encode(&body.entry_id(&P)), ""),
                screen,
            )
        };
        let (p1, s1) = prompt(&guest);
        let (p2, s2) = prompt(&other);
        assert!(s1.contains(&super::super::member_fp(&P, &guest)), "{s1}");
        assert_ne!(s1, s2);
        assert_ne!(p1, p2);
        let mut hub2 = st.hubs[0].clone();
        hub2.port4 = 6000;
        hub2.suites = 3;
        let line = super::super::approve::line_text(
            &P,
            &m,
            &k5roster::approve::Line::HubChanged(
                Box::new(st.hubs[0].clone()),
                Box::new(hub2.clone()),
            ),
        );
        assert!(
            line.contains(&super::super::hub_fp(&P, &st.hubs[0])),
            "{line}"
        );
        assert!(line.contains(&super::super::hub_fp(&P, &hub2)), "{line}");
        assert!(line.contains("suites 2 → 3"), "{line}");
        assert!(line.contains("192.0.2.1:5000 → 192.0.2.1:6000"), "{line}");
        assert!(!line.contains("counter"), "{line}");
    }

    /// `approve rules add|remove`: the rules block with the rule added at the end, or taken
    /// out; the screen line and the prompt both show the rule in full and the block's
    /// 128-bit fingerprint after the change, so two rules apart only in a port, or two
    /// blocks apart only in their order, are prompted differently.
    #[test]
    fn a_rules_change_shows_the_rule_and_the_blocks_fingerprint_after() {
        use super::super::approve::{body_on_head, rules, rules_after_line};
        let (a, b) = (SoftKey::new(1), SoftKey::new(2));
        let (st, m) = network(&[&a, &b]);
        let w = |s: &str| -> Vec<String> { s.split(' ').map(String::from).collect() };
        // One argument with the whole rule, or its words apart: the same change.
        let one = rules(&st, &w("add member:alpha any tcp 22")).unwrap();
        let apart = rules(&st, &["add".into(), "member:alpha any tcp 22".into()]).unwrap();
        assert_eq!(one, apart);
        let Change::SetRules(block) = &one else {
            panic!("{one:?}")
        };
        assert_eq!(block.len(), 1);
        let alpha = st
            .members
            .iter()
            .find(|x| name_text(&x.name) == "alpha")
            .unwrap();
        assert_eq!((block[0].from_kind, block[0].from), (2, alpha.peer_id));
        assert_eq!((block[0].to_kind, block[0].proto), (0, 6));
        assert_eq!((block[0].port_lo, block[0].port_hi), (22, 22));
        let prompt = |c: &Change| {
            let body = body_on_head(&P, &m, c).unwrap();
            let (prep, shown) = Prepared::entry(&P, &m, &body.encode(), &a.record()).unwrap();
            let screen: Vec<String> = shown
                .lines
                .iter()
                .map(|l| super::super::approve::line_text(&P, &m, l))
                .collect();
            (prep.reason().to_string(), screen.join("\n"))
        };
        let (p1, s1) = prompt(&one);
        let fp = super::super::rules_fp(&P, block);
        for t in [&p1, &s1] {
            assert!(t.contains("ADDS access rule alpha"), "{t}");
            assert!(t.contains("→ any tcp ports 22-22"), "{t}");
        }
        assert!(
            p1.contains(&format!("RULES after this entry: 1 rule, fingerprint {fp}")),
            "{p1}"
        );
        assert_eq!(
            rules_after_line(&P, &one).unwrap(),
            format!("RULES after this entry: 1 rule, fingerprint {fp}")
        );
        // Port 23 instead: another rule, another fingerprint, another prompt.
        let other = rules(&st, &w("add member:alpha any tcp 23")).unwrap();
        let (p2, _) = prompt(&other);
        assert_ne!(
            p1.replace(&fp, ""),
            p2.replace(
                &super::super::rules_fp(
                    &P,
                    match &other {
                        Change::SetRules(r) => r,
                        _ => unreachable!(),
                    }
                ),
                ""
            )
        );
        assert_ne!(rules_after_line(&P, &one), rules_after_line(&P, &other));
        // On a state holding both, in either order: the fingerprints differ (the order of
        // the rules is the block's, control §3.6).
        let mut s2 = st.clone();
        let Change::SetRules(b1) = rules(&s2, &w("add any any icmp")).unwrap() else {
            unreachable!()
        };
        s2.rules = b1;
        let Change::SetRules(b2) = rules(&s2, &w("add member:alpha any udp 53")).unwrap() else {
            unreachable!()
        };
        // Added at the end: the block's order kept.
        assert_eq!((b2.len(), b2[0].proto, b2[1].proto), (2, 1, 17));
        let mut swapped = b2.clone();
        swapped.reverse();
        assert_ne!(
            super::super::rules_fp(&P, &b2),
            super::super::rules_fp(&P, &swapped)
        );
        // Removed: the rule leaves the block, the rest stays in order.
        s2.rules = b2;
        let Change::SetRules(b3) = rules(&s2, &w("remove any any icmp")).unwrap() else {
            unreachable!()
        };
        assert_eq!(b3.len(), 1);
        assert_eq!(b3[0].proto, 17);
        // Refused: a rule held already, one not held, one that does not read, no rule, a
        // word other than add or remove, a member the roster does not have.
        let why = |s: &str| rules(&s2, &w(s)).unwrap_err().msg;
        assert!(why("add any any icmp").contains("in the rules already"));
        assert!(why("remove any any tcp").contains("not in the rules"));
        assert!(why("add any any icmp 7").contains("takes no ports"));
        assert!(
            why("add member:nobody any tcp").contains("nobody"),
            "{}",
            why("add member:nobody any tcp")
        );
        assert!(why("swap any any icmp").contains("rules add or rules remove"));
        assert!(rules(&s2, &w("add")).is_err());
        assert!(rules(&s2, &[]).is_err());
    }

    /// A prompt never passes MAX_PROMPT: a birth of many members keeps its id and every
    /// word of authority, and counts the machines that do not fit; the screen lists them
    /// all. The owner's check prompt is the longest there is.
    #[test]
    fn a_prompt_is_bounded_and_says_what_it_left_to_the_screen() {
        let (a, b) = (SoftKey::new(1), SoftKey::new(2));
        let mut st = state(&[a.record(), b.record()]);
        for n in 0..40u8 {
            st.members
                .push(member(0x80 + n, &format!("m{n}"), 3, [198, 18, 0, 100 + n]));
        }
        st.members.sort_by_key(|m| m.peer_id);
        st.well_formed(&P).unwrap();
        let body = super::super::network::birth_body(&P, &st);
        let (prep, _) = Prepared::birth(&P, &body.encode(), &a.record()).unwrap();
        let r = prep.reason();
        assert!(
            r.chars().count() <= MAX_PROMPT,
            "{} characters",
            r.chars().count()
        );
        assert!(r.contains(&hex::encode(&body.entry_id(&P))), "{r}");
        assert!(r.contains(&super::super::hybrid_fp(&P, &st.standby)), "{r}");
        assert!(r.contains(&super::super::rules_fp(&P, &st.rules)), "{r}");
        assert!(r.ends_with("more, on the screen"), "{r}");
        let screen = super::super::network::describe(&P, "lab", &body.entry_id(&P), &st, None);
        for m in &st.members {
            assert!(screen.contains(&super::super::member_fp(&P, m)));
        }
        let c = Prepared::check(&P, &a.record(), &[5; 16]);
        assert!(c.reason().ends_with("END OF PROMPT"));
        let n = c.reason().chars().count();
        assert!(n <= MAX_PROMPT && n > MAX_PROMPT - 10, "{n}");
        let mut out = Vec::new();
        check(&P, &a, &mut out).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("END OF PROMPT"));
    }

    /// The folders above the approver directory: root's and not group- or
    /// world-writable, each; the first that is not is named.
    #[test]
    fn the_folders_above_the_directory_are_roots_and_written_by_no_one_else() {
        let ok = vec![
            (PathBuf::from("/var/db"), 0, 0o755),
            (PathBuf::from("/var"), 0, 0o755),
            (PathBuf::from("/"), 0, 0o755),
        ];
        judge_parents(&ok).unwrap();
        for (i, uid, mode, why) in [
            (0, 501, 0o755, "not root"),
            (1, 0, 0o775, "group- or world-writable"),
            (2, 0, 0o1777, "group- or world-writable"),
        ] {
            let mut c = ok.clone();
            c[i] = (c[i].0.clone(), uid, mode);
            let e = judge_parents(&c).unwrap_err();
            assert!(
                e.contains(why) && e.contains(&c[i].0.display().to_string()),
                "{e}"
            );
        }
        // On disk: a directory under a folder anyone may write is refused, naming it.
        let d = scratch("parents");
        let open = d.join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let e = check_parents(&open.join("approver")).unwrap_err();
        assert!(e.msg.contains(&open.display().to_string()), "{}", e.msg);
        let _ = fs::remove_dir_all(&d);
    }

    /// An add shows the machine's name, role, addresses and device key; entry 0 shows
    /// the whole network, this approver marked.
    #[test]
    fn an_add_and_a_birth_are_shown_by_their_fields() {
        let (a, b) = (SoftKey::new(1), SoftKey::new(2));
        let (st, m) = network(&[&a, &b]);
        let guest = member(0x45, "guest", 2, [198, 18, 0, 77]);
        let body = super::super::approve::body_on_head(
            &P,
            &m,
            &Change::AddMember(Box::new(guest.clone())),
        )
        .unwrap();
        let (prepared, _) = Prepared::entry(&P, &m, &body.encode(), &a.record()).unwrap();
        let want = format!(
            "ADDS member guest (server) at 198.18.0.77 and {}, device key {}, record {}",
            Ipv6Addr::from(guest.v6),
            hex::encode(&guest.peer_id),
            super::super::member_fp(&P, &guest)
        );
        assert!(prepared.reason().contains(&want), "{}", prepared.reason());
        let birth = super::super::network::birth_body(&P, &st);
        let (pb, st_b) = Prepared::birth(&P, &birth.encode(), &b.record()).unwrap();
        assert_eq!(st_b, st);
        assert_eq!(pb.digest(), &birth.approval_digest(&P));
        assert!(pb.reason().contains("(THIS DEVICE)"), "{}", pb.reason());
        assert!(
            pb.reason().contains("alpha (admin) record "),
            "{}",
            pb.reason()
        );
        assert!(
            pb.reason().contains("2 for a routine change"),
            "{}",
            pb.reason()
        );
        // A birth that does not list this approver is not prepared for it.
        assert!(Prepared::birth(&P, &birth.encode(), &SoftKey::new(9).record()).is_err());
        // Nor is an ordinary body taken as a birth.
        assert!(Prepared::birth(&P, &body.encode(), &a.record()).is_err());
    }

    /// `doctor`'s line for the approver directory: ok when excluded, fail with the
    /// command that excludes it when not, warn when it could not be read; and nothing
    /// to say for a directory that is not there.
    #[test]
    fn doctor_says_whether_the_approver_directory_is_kept_out_of_backups() {
        let dir = Path::new(DEFAULT_DIR);
        let (s, t) = backups_check_text(dir, &Ok(true));
        assert_eq!(s, "ok");
        assert!(t.contains("is excluded from Time Machine"), "{t}");
        let (s, t) = backups_check_text(dir, &Ok(false));
        assert_eq!(s, "fail");
        assert!(
            t.contains("NOT excluded")
                && t.contains("sudo tmutil addexclusion /var/db/k5net-approver"),
            "{t}"
        );
        let (s, t) = backups_check_text(dir, &Err("Permission denied".into()));
        assert_eq!(s, "warn");
        assert!(t.contains("Permission denied"), "{t}");
        let d = scratch("no-approver");
        assert_eq!(backups_now(&d.join("absent")), None);
        let _ = fs::remove_dir_all(&d);
    }

    /// A new approver directory carries Time Machine's sticky exclusion (its extended
    /// attribute, which `tmutil isexcluded` would not show missing under a temporary
    /// folder); one that was there already is judged, not changed.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_new_approver_directory_is_kept_out_of_time_machine() {
        let d = scratch("backups");
        let dir = d.join("approver");
        approver_dir(&dir, true).unwrap();
        assert_eq!(backup_excluded(&dir), Ok(true));
        assert_eq!(backups_now(&dir), Some(Ok(true)));
        // Made by hand without it: judged as it is, and left so.
        let other = d.join("by-hand");
        fs::DirBuilder::new().mode(0o700).create(&other).unwrap();
        assert_eq!(backup_excluded(&other), Ok(false));
        approver_dir(&other, true).unwrap();
        assert_eq!(backup_excluded(&other), Ok(false));
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(all(target_os = "macos", feature = "dev-approver-test"))]
    mod enclave {
        use super::*;

        /// The Enclave path through the tool's own files: enroll (test access) writes the
        /// key file and the record 0600 in a 0700 directory; the key opens and approves
        /// what was prepared; a file whose blob is another key's (its hash fixed up to
        /// match) is refused by the Enclave's own check; and re-enrolment makes a new
        /// key beside the old one until promote renames it in.
        #[test]
        fn enroll_open_approve_swap_and_replace() {
            enclave_for_tests();
            let d = scratch("enclave");
            let dir = d.join("approver");
            let mut out = Vec::new();
            let access = k5enclave::Access::TestPrivateKeyUse;
            enroll(&P, &dir, "alice", false, access, &mut out).unwrap();
            let text = String::from_utf8_lossy(&out).to_string();
            assert!(text.contains("fingerprint "), "{text}");
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            for f in ["alice.key", "alice.record"] {
                assert_eq!(
                    fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            let (name, record) = read_record_file(&dir.join("alice.record")).unwrap();
            assert_eq!(name, "alice");
            // Never enrolled twice under one name.
            assert!(enroll(&P, &dir, "alice", false, access, &mut out).is_err());
            let key = EnclaveKey::open(&P, &dir, "alice").unwrap();
            assert_eq!(key.record(), record);
            let other = SoftKey::new(2);
            let st = state(&[record, other.record()]);
            let birth = super::super::super::network::birth_body(&P, &st);
            let (prepared, _) = Prepared::birth(&P, &birth.encode(), &record).unwrap();
            let sig = approve_with(&key, &prepared).unwrap();
            token_verify(&record, &birth.approval_digest(&P), &sig).unwrap();

            // Bob's blob in alice's file, its hash made to match: the Enclave restores
            // bob's key, whose public key is not the record's.
            enroll(&P, &dir, "bob", false, access, &mut out).unwrap();
            let a = KeyFile::decode(&P, &read_private(&dir.join("alice.key")).unwrap()).unwrap();
            let b = KeyFile::decode(&P, &read_private(&dir.join("bob.key")).unwrap()).unwrap();
            let swapped = KeyFile {
                blob: b.blob.clone(),
                ..a.clone()
            };
            write_private_new(&dir, "mallory.key", &swapped.encode(&P)).unwrap();
            let why = EnclaveKey::open(&P, &dir, "mallory")
                .map(|_| ())
                .unwrap_err();
            assert!(
                why.msg.contains("not the one its record names"),
                "{}",
                why.msg
            );

            // Re-enrolment: the new key beside the old, the old still in use; its
            // enrolment fingerprint under the network's id (control §1, draft 117).
            let network = [0x5a; 32];
            let mut said = Vec::new();
            enroll_for(&P, &dir, "alice", true, access, Some(network), &mut said).unwrap();
            let said = String::from_utf8(said).unwrap();
            let (_, new_record) = read_record_file(&dir.join("alice.new.record")).unwrap();
            assert_ne!(new_record, record);
            assert!(
                said.contains(&crate::tools::key_fp_under(&P, &network, &new_record)),
                "{said}"
            );
            assert!(
                !said.contains(&crate::tools::key_fp(&P, &new_record)),
                "the birth's fingerprint shown for a running network: {said}"
            );
            assert_eq!(
                EnclaveKey::open(&P, &dir, "alice").unwrap().record(),
                record
            );
            assert!(enroll(&P, &dir, "alice", true, access, &mut out).is_err());
            promote_files(&dir, "alice").unwrap();
            assert_eq!(
                EnclaveKey::open(&P, &dir, "alice").unwrap().record(),
                new_record
            );
            let _ = fs::remove_dir_all(&d);
        }

        /// The default unlock, Touch ID or the password (`userPresence`): a key made with
        /// it opens as itself (its access control read back), its record says so, and
        /// its key file made to say Touch ID alone is refused by the Enclave's own read
        /// back: the judge takes only what was chosen. (Nothing is signed: with a person
        /// allowed, a signature would wait for one.)
        #[test]
        fn a_touch_id_or_password_key_opens_as_itself_and_as_nothing_else() {
            enclave_for_tests();
            let d = scratch("enclave-unlock");
            let dir = d.join("approver");
            let mut out = Vec::new();
            let access = k5enclave::Access::TouchIdOrPassword;
            enroll(&P, &dir, "erin", false, access, &mut out).unwrap();
            let text = String::from_utf8_lossy(&out).to_string();
            assert!(text.contains("unlock touch-id-or-password ("), "{text}");
            let r = read_record(&dir.join("erin.record")).unwrap();
            assert_eq!(r.unlock, ACCESS_TOUCH_ID_OR_PASSWORD);
            let key = EnclaveKey::open(&P, &dir, "erin").unwrap();
            assert_eq!(key.record(), r.key);
            let f = KeyFile::decode(&P, &read_private(&dir.join("erin.key")).unwrap()).unwrap();
            assert_eq!(f.access, ACCESS_TOUCH_ID_OR_PASSWORD);
            let strict = KeyFile {
                access: ACCESS_TOUCH_ID,
                ..f.clone()
            };
            write_private_new(&dir, "strict.key", &strict.encode(&P)).unwrap();
            let why = EnclaveKey::open(&P, &dir, "strict")
                .map(|_| ())
                .unwrap_err();
            assert!(
                why.msg.contains("not the one its key file names"),
                "{}",
                why.msg
            );
            let _ = fs::remove_dir_all(&d);
        }

        /// A key that needs the user, with nobody to ask: refused, nothing signed.
        #[test]
        fn a_refused_touch_id_signs_nothing() {
            enclave_for_tests();
            let d = scratch("enclave-refused");
            let dir = d.join("approver");
            let mut out = Vec::new();
            enroll(
                &P,
                &dir,
                "carol",
                false,
                k5enclave::Access::TestUserPresence,
                &mut out,
            )
            .unwrap();
            let key = EnclaveKey::open(&P, &dir, "carol").unwrap();
            let st = state(&[key.record(), SoftKey::new(2).record()]);
            let birth = super::super::super::network::birth_body(&P, &st);
            let (prepared, _) = Prepared::birth(&P, &birth.encode(), &key.record()).unwrap();
            let why = approve_with(&key, &prepared).unwrap_err();
            assert!(
                why.msg.contains("Touch ID was cancelled or did not match"),
                "{}",
                why.msg
            );
            let _ = fs::remove_dir_all(&d);
        }
    }
}
