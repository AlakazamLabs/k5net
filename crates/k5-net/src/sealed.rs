//! The signer key at rest (the run sheet's T0, T2 and T5c).
//!
//! **Sealed** (`signer-key sealed`, where the host has a TPM): `k5net key --signer
//! --sealed` makes the key in memory and hands it to `systemd-creds encrypt` on its
//! standard input, which writes the credential ([`Config::signer_credential`]); the key
//! is never in a file in the clear, nor in an argument or the environment. The tool then
//! opens the credential with `systemd-creds decrypt` and checks that it holds the key whose
//! public half it reports. The daemon reads the key only from the credentials directory
//! systemd gives it (`LoadCredentialEncrypted=`); the offline tools (`network record`,
//! `network cosign`) open the credential with [`open_sealed`]. A credential that won't
//! open is a plain refusal everywhere.
//!
//! **A file** (no TPM): `keys/signer-key`, which [`check_plain_signer_key`] checks before
//! the signer starts: the daemon's own user's, 0600, in its 0700 folder `keys/` and the
//! 0700 state folder that holds it, both that user's; and every folder above those, up
//! to `/` (`/var/lib`, `/var`, `/`), root's alone and neither group- nor world-writable,
//! so no one else can swap a folder on the way. And the daemon says once, as a warning,
//! that the key is not sealed ([`unsealed_warning`]).

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use k5p_crypto::{Provider, Zeroizing};

use crate::config::Config;
use crate::node::run::{KEY_FILE_LEN, KEY_FILE_VERSION, key_name};
use crate::node::{KeyKind, SigningKey};

/// The program that seals and opens credentials: systemd's, found on the `PATH` (`sudo`'s
/// own `secure_path` on the signer's host).
pub const CREDS: &str = "systemd-creds";

/// The credential's name: the key file's, which the daemon reads in its credentials
/// directory and the drop-in's `LoadCredentialEncrypted=` gives.
pub fn credential_name() -> &'static str {
    key_name(KeyKind::Signer)
}

/// The public half of a signer key (Ed25519's 32 bytes, then ML-DSA-65's 1,952).
pub fn public_of<P: Provider>(p: &P, key: &SigningKey) -> Result<Vec<u8>, String> {
    let seed: &[u8; 32] = key
        .bytes()
        .try_into()
        .map_err(|_| "a signer key's seed is 32 bytes".to_string())?;
    let secret = k5control::sig::HybridSecret::from_seed(p, seed)
        .map_err(|_| "the signer key's seed made no key pair".to_string())?;
    let public = secret.public();
    let mut out = public.ed.to_vec();
    out.extend_from_slice(&public.mldsa[..]);
    Ok(out)
}

/// A key file's bytes (the version byte and the seed) as a key, or why not.
fn key_of(b: &[u8], what: &str) -> Result<SigningKey, String> {
    if b.len() != KEY_FILE_LEN || b[0] != KEY_FILE_VERSION {
        return Err(format!(
            "{what} is not a signer key ({} bytes; a key is {KEY_FILE_LEN}, the version byte \
             {KEY_FILE_VERSION} and the 32-byte seed)",
            b.len()
        ));
    }
    Ok(SigningKey::new(Zeroizing::new(b[1..].to_vec())))
}

/// Makes a new signer key and seals it into `out` (`k5net key --signer --sealed`): the
/// key's bytes go from memory to `systemd-creds encrypt` on its standard input, bound to
/// this host's TPM and host key, with no PCR. Then the credential is opened
/// ([`open_sealed`]) and must hold the same key. Its public half is returned. Refused if
/// `out` is there already; on any failure the credential is removed and nothing is left.
pub fn seal_new_signer_key<P: Provider>(p: &P, out: &Path) -> Result<Vec<u8>, String> {
    seal_new_signer_key_named(p, out, credential_name())
}

/// [`seal_new_signer_key`] as the credential `name` (`signer-key-next`, the brand-new key
/// of the retiring re-root, re-root part 2).
pub fn seal_new_signer_key_named<P: Provider>(
    p: &P,
    out: &Path,
    name: &str,
) -> Result<Vec<u8>, String> {
    if out.symlink_metadata().is_ok() {
        return Err(format!(
            "{}: there already: a signer key is sealed there, and no new one is made",
            out.display()
        ));
    }
    let dir = out
        .parent()
        .ok_or_else(|| format!("{}: no folder", out.display()))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut file = Zeroizing::new(vec![0u8; KEY_FILE_LEN]);
    file[0] = KEY_FILE_VERSION;
    crate::random::os_random(&mut file[1..]).map_err(|e| format!("the system's generator: {e}"))?;
    let public = public_of(p, &SigningKey::new(Zeroizing::new(file[1..].to_vec())))?;
    let sealed = encrypt_named(&file, out, name);
    drop(file);
    let checked = sealed.and_then(|()| {
        let back = key_of(
            &open_named(out, name, KEY_FILE_LEN)?,
            &format!("what {} opens to", out.display()),
        )?;
        if public_of(p, &back)? != public {
            return Err(format!(
                "{} opens to another key than the one made: it is not kept",
                out.display()
            ));
        }
        Ok(())
    });
    if let Err(why) = checked {
        let _ = fs::remove_file(out);
        return Err(why);
    }
    Ok(public)
}

/// `systemd-creds encrypt` with `bytes` on its standard input, into `out`, as the
/// credential `name` (the signer key's, or the standby's transport key, re-root part 2).
/// Refused if `out` is there already. The credential is root's (the tools run as root)
/// and mode 0600 from the start: `systemd-creds` writes it to its standard output, not
/// to a file of its own making (which it leaves at 0644), and it goes into a staged file
/// made 0600 beside `out`, then renamed to `out`. On any failure nothing is left.
pub fn encrypt_named(bytes: &[u8], out: &Path, name: &str) -> Result<(), String> {
    encrypt_with(CREDS, bytes, out, name)
}

/// [`encrypt_named`] with `program` in place of `systemd-creds`.
fn encrypt_with(program: &str, bytes: &[u8], out: &Path, name: &str) -> Result<(), String> {
    if out.symlink_metadata().is_ok() {
        return Err(format!(
            "{}: there already: nothing is sealed over it",
            out.display()
        ));
    }
    let mut child = Command::new(program)
        .args([
            "encrypt",
            "--with-key=host+tpm2",
            "--tpm2-pcrs=",
            &format!("--name={name}"),
            "-",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e} (it is systemd's, 250 or later)"))?;
    let wrote = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no standard input"))
        .and_then(|mut i| i.write_all(bytes));
    let done = child
        .wait_with_output()
        .map_err(|e| format!("{program} encrypt: {e}"))?;
    if !done.status.success() {
        return Err(format!(
            "{program} encrypt failed ({}): {}",
            done.status,
            String::from_utf8_lossy(&done.stderr).trim()
        ));
    }
    wrote.map_err(|e| format!("{program} encrypt: the key could not be handed over: {e}"))?;
    if done.stdout.is_empty() {
        return Err(format!("{program} encrypt wrote no credential"));
    }
    keep_0600(out, &done.stdout)
}

/// Writes `cred` to `out` through a staged file beside it that is made mode 0600 (and
/// set to it, whatever the umask took away), synced, then renamed to `out`: the
/// credential is never readable by another user, not for a moment. On a failure the
/// staged file is removed.
fn keep_0600(out: &Path, cred: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let dir = out
        .parent()
        .ok_or_else(|| format!("{}: no folder", out.display()))?;
    let file_name = out
        .file_name()
        .ok_or_else(|| format!("{}: no file name", out.display()))?;
    let staged = dir.join(format!(
        ".{}.sealing-{}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)
        .map_err(|e| format!("{}: {e}", staged.display()))
        .and_then(|mut f| {
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .and_then(|()| f.write_all(cred))
                .and_then(|()| f.sync_all())
                .map_err(|e| {
                    let _ = fs::remove_file(&staged);
                    format!("{}: {e}", staged.display())
                })
        });
    written?;
    fs::rename(&staged, out).map_err(|e| {
        let _ = fs::remove_file(&staged);
        format!("{}: {e}", out.display())
    })
}

/// Opens the sealed signer key at `path` with `systemd-creds decrypt` (root's: it needs
/// the host key and the TPM), the key read from its standard output into memory alone.
/// A credential that won't open (another host, a TPM cleared, a file changed) is refused
/// with what `systemd-creds` said.
pub fn open_sealed(path: &Path) -> Result<SigningKey, String> {
    let mut child = Command::new(CREDS)
        .args(["decrypt", &format!("--name={}", credential_name())])
        .arg(path)
        .arg("-")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{CREDS}: {e} (it is systemd's, 250 or later)"))?;
    let mut b = Zeroizing::new(Vec::with_capacity(KEY_FILE_LEN + 1));
    let read = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no standard output"))
        .and_then(|o| o.take(KEY_FILE_LEN as u64 + 1).read_to_end(&mut b));
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let status = child.wait().map_err(|e| format!("{CREDS} decrypt: {e}"))?;
    if !status.success() {
        return Err(format!(
            "the sealed signer key {} won't open on this host: {CREDS} decrypt failed ({status}): {}",
            path.display(),
            err.trim()
        ));
    }
    read.map_err(|e| format!("{CREDS} decrypt: {e}"))?;
    key_of(&b, &format!("what {} opens to", path.display()))
}

/// Opens the credential `name` at `path` with `systemd-creds decrypt`, into memory alone:
/// at most `max` bytes (re-root part 2's transport key). A credential that won't open is
/// refused with what `systemd-creds` said.
pub fn open_named(path: &Path, name: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut child = Command::new(CREDS)
        .args(["decrypt", &format!("--name={name}")])
        .arg(path)
        .arg("-")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{CREDS}: {e} (it is systemd's, 250 or later)"))?;
    let mut b = Zeroizing::new(Vec::with_capacity(max + 1));
    let read = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no standard output"))
        .and_then(|o| o.take(max as u64 + 1).read_to_end(&mut b));
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let status = child.wait().map_err(|e| format!("{CREDS} decrypt: {e}"))?;
    let opened = status.success();
    if !opened {
        return Err(format!(
            "{} won't open on this host: {CREDS} decrypt failed ({status}): {}",
            path.display(),
            err.trim()
        ));
    }
    read.map_err(|e| format!("{CREDS} decrypt: {e}"))?;
    if b.len() > max {
        return Err(format!("{} opens to more than {max} bytes", path.display()));
    }
    Ok(b)
}

/// The signer key, wherever this machine keeps it, for the offline tools: opened from its
/// credential when sealed, else read from `keys/signer-key` by the key file's rules.
pub fn signer_key(cfg: &Config) -> Result<SigningKey, String> {
    if cfg.signer_key_sealed {
        return open_sealed(&cfg.signer_credential);
    }
    let keys = cfg.state_dir.join("keys");
    crate::node::run::read_signing_key(&keys, KeyKind::Signer).map_err(|e| {
        format!(
            "{}: {e} (`k5net key --signer` makes it)",
            keys.join(credential_name()).display()
        )
    })
}

/// A folder or file as [`judge_plain`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// Its path.
    pub path: PathBuf,
    /// Its owner.
    pub uid: u32,
    /// Its mode's permission bits.
    pub mode: u32,
}

/// The key file's rules for a signer key kept as a file: `chain[0]` the key file,
/// `chain[1]` its folder (`keys/`), `chain[2]` the state folder that holds it, then each
/// folder above, up to `/`. The file is `euid`'s (the daemon's own user's) and 0600; its
/// folder and the state folder are `euid`'s and 0700; every folder above is root's alone
/// (uid 0) and neither group- nor world-writable. The first that breaks a rule is named,
/// with what is wrong.
pub fn judge_plain(chain: &[Seen], euid: u32) -> Result<(), String> {
    let [key, folder, state, above @ ..] = chain else {
        return Err("no key file, key folder and state folder to judge".into());
    };
    if key.uid != euid {
        return Err(format!(
            "{} is owned by uid {}, not by the signer's own user (uid {euid}): the key file \
             is that user's alone",
            key.path.display(),
            key.uid
        ));
    }
    if key.mode != 0o600 {
        return Err(format!(
            "{} is mode {:o}: a signer key file is mode 0600",
            key.path.display(),
            key.mode
        ));
    }
    for f in [folder, state] {
        if f.uid != euid || f.mode != 0o700 {
            return Err(format!(
                "{} is uid {}'s, mode {:o}: the key's folder and the state folder holding it \
                 are the signer's user's (uid {euid}), mode 0700",
                f.path.display(),
                f.uid,
                f.mode
            ));
        }
    }
    for d in above {
        if d.mode & 0o022 != 0 {
            return Err(format!(
                "{} is group- or world-writable (mode {:o}): anyone who can write there \
                 could swap the folders below it",
                d.path.display(),
                d.mode
            ));
        }
        if d.uid != 0 {
            return Err(format!(
                "{} is owned by uid {}, not root: its owner could swap the folders below it \
                 (the folders above the signer's state are root's alone)",
                d.path.display(),
                d.uid
            ));
        }
    }
    Ok(())
}

/// The key file `keys/signer-key` and the folders up to `/`, as they are, for
/// [`judge_plain`]: the folder's path with its links resolved; the file itself never a
/// link.
pub fn seen_chain(keys: &Path) -> Result<Vec<Seen>, String> {
    let file = keys.join(credential_name());
    let m = file
        .symlink_metadata()
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if !m.file_type().is_file() {
        return Err(format!("{}: not a plain file", file.display()));
    }
    let mut chain = vec![Seen {
        path: file,
        uid: m.uid(),
        mode: m.mode() & 0o7777,
    }];
    let real = fs::canonicalize(keys).map_err(|e| format!("{}: {e}", keys.display()))?;
    let mut d = Some(real.as_path());
    while let Some(x) = d {
        let m = fs::metadata(x).map_err(|e| format!("{}: {e}", x.display()))?;
        chain.push(Seen {
            path: x.to_path_buf(),
            uid: m.uid(),
            mode: m.mode() & 0o7777,
        });
        d = x.parent();
    }
    Ok(chain)
}

/// Before the signer starts with its key as a file (`signer-key file`): when
/// `keys/signer-key` is there, it and its folders must pass [`judge_plain`] for the
/// daemon's user `euid`. (A signer with no key file at all signs nothing, and says so when
/// asked to.)
pub fn check_plain_signer_key(cfg: &Config, euid: u32) -> Result<(), String> {
    let keys = cfg.state_dir.join("keys");
    if keys.join(credential_name()).symlink_metadata().is_err() {
        return Ok(());
    }
    judge_plain(&seen_chain(&keys)?, euid)
}

/// Whether this host has a TPM (Linux: an entry in `/sys/class/tpm`, which the signer's
/// unit still sees; its `/dev` is private).
pub fn tpm_present() -> bool {
    fs::read_dir("/sys/class/tpm")
        .map(|mut r| r.next().is_some())
        .unwrap_or(false)
}

/// The warning a signer whose key is a file logs once at start: the ruling's words when
/// the host has no TPM, with what to do instead.
pub fn unsealed_warning(tpm: bool) -> &'static str {
    if tpm {
        "signer key NOT sealed, though this host has a TPM: seal it (RUN-SHEET T2, `k5net key --signer --sealed`)"
    } else {
        "signer key NOT sealed: this host has no TPM; keep the signer on full-disk encryption"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(path: &str, uid: u32, mode: u32) -> Seen {
        Seen {
            path: PathBuf::from(path),
            uid,
            mode,
        }
    }

    const ME: u32 = 990;

    fn good() -> Vec<Seen> {
        vec![
            s("/var/lib/k5net-signer/keys/signer-key", ME, 0o600),
            s("/var/lib/k5net-signer/keys", ME, 0o700),
            s("/var/lib/k5net-signer", ME, 0o700),
            s("/var/lib", 0, 0o755),
            s("/var", 0, 0o755),
            s("/", 0, 0o755),
        ]
    }

    /// The key file's rules (condition 1): the layout T1 and T2 make passes; each
    /// way to break it is refused, naming the place.
    #[test]
    fn a_plain_signer_keys_file_and_folders_are_judged() {
        assert_eq!(judge_plain(&good(), ME), Ok(()));
        let broken: Vec<(usize, u32, u32, &str)> = vec![
            (0, 0, 0o600, "not by the signer's own user"),
            (0, ME, 0o640, "mode 640"),
            (0, ME, 0o400, "mode 400"),
            (1, 0, 0o700, "the key's folder"),
            (1, ME, 0o750, "the key's folder"),
            (2, 1234, 0o700, "the state folder"),
            (2, ME, 0o755, "the state folder"),
            (3, 0, 0o775, "group- or world-writable"),
            (4, 0, 0o757, "group- or world-writable"),
            (5, 0, 0o1777, "group- or world-writable"),
            (3, 1234, 0o755, "not root"),
            // A folder above the state owned by the signer's own user: refused too.
            (3, ME, 0o755, "not root"),
            (4, ME, 0o700, "not root"),
        ];
        for (at, uid, mode, says) in broken {
            let mut c = good();
            c[at].uid = uid;
            c[at].mode = mode;
            let e = judge_plain(&c, ME).unwrap_err();
            assert!(e.contains(says), "{at} {uid} {mode:o}: {e}");
            assert!(e.contains(&c[at].path.display().to_string()), "{e}");
        }
        assert!(judge_plain(&good()[..2], ME).is_err());
    }

    /// A real folder with a group-writable folder above the key's: refused, naming it,
    /// whatever lies further up (the nearest is judged first).
    #[test]
    fn a_writable_folder_above_the_keys_is_refused_on_disk() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("k5net-sealed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let keys = d.join("shared").join("state").join("keys");
        fs::create_dir_all(&keys).unwrap();
        let set = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        fs::write(keys.join("signer-key"), [1u8; 33]).unwrap();
        set(&keys.join("signer-key"), 0o600);
        set(&keys, 0o700);
        set(&d.join("shared").join("state"), 0o700);
        set(&d.join("shared"), 0o775);
        let me = fs::metadata(&keys).unwrap().uid();
        let chain = seen_chain(&keys).unwrap();
        assert_eq!(chain[0].path, keys.join("signer-key"));
        assert_eq!(chain.last().unwrap().path, PathBuf::from("/"));
        let e = judge_plain(&chain, me).unwrap_err();
        assert!(
            e.contains("shared") && e.contains("group- or world-writable"),
            "{e}"
        );
        // Not writable, but the test's own user's, as the state above it is: refused, for
        // the folders above the state are root's alone (run as root, this is the next one
        // up; the test never runs as root).
        set(&d.join("shared"), 0o755);
        if me != 0 {
            let e = judge_plain(&seen_chain(&keys).unwrap(), me).unwrap_err();
            assert!(e.contains("shared") && e.contains("not root"), "{e}");
        }
        fs::remove_file(keys.join("signer-key")).unwrap();
        std::os::unix::fs::symlink("/dev/null", keys.join("signer-key")).unwrap();
        assert!(seen_chain(&keys).unwrap_err().contains("not a plain file"));
        let _ = fs::remove_dir_all(&d);
    }

    /// The credential is mode 0600 when it is there (the tools run as root, so root's):
    /// `systemd-creds` makes its own output file 0644. A stand-in that writes the file
    /// it is given at 0644, as `systemd-creds` does, and its standard output when given
    /// `-`: the credential must be 0600 and hold what the stand-in made of the bytes, and
    /// nothing else is left in the folder. A stand-in that fails leaves nothing.
    #[test]
    fn a_sealed_credential_is_mode_0600_from_the_start() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("k5net-sealed-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let creds = d.join("bin");
        let store = d.join("credstore");
        fs::create_dir_all(&creds).unwrap();
        fs::create_dir_all(&store).unwrap();
        let fake = creds.join("systemd-creds");
        fs::write(
            &fake,
            "#!/bin/sh\n\
             # The output is the last argument: a file made 0644, or - for standard output.\n\
             last=\n\
             for a in \"$@\"; do last=$a; done\n\
             if [ \"$last\" = - ]; then printf 'sealed:'; cat; exit 0; fi\n\
             umask 022\n\
             { printf 'sealed:'; cat; } >\"$last\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        // A script just written may be "busy" for a moment: another test's child, forked
        // while it was open, still holds it until that child's exec. Only that is retried.
        let run = |program: &Path, out: &Path, name: &str| {
            for _ in 0..100 {
                match encrypt_with(program.to_str().unwrap(), &[7u8; 33], out, name) {
                    Err(e) if e.contains("Text file busy") => {
                        std::thread::sleep(std::time::Duration::from_millis(20))
                    }
                    r => return r,
                }
            }
            panic!("{}: busy for 2 s", program.display())
        };
        let out = store.join("signer-key.cred");
        let key = [7u8; 33];
        run(&fake, &out, "signer-key").unwrap();
        let m = fs::metadata(&out).unwrap();
        assert_eq!(
            m.mode() & 0o7777,
            0o600,
            "the credential is mode {:o}",
            m.mode() & 0o7777
        );
        let mut want = b"sealed:".to_vec();
        want.extend_from_slice(&key);
        assert_eq!(fs::read(&out).unwrap(), want);
        let left: Vec<_> = fs::read_dir(&store)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("signer-key.cred")]);
        // Nothing sealed over a credential that is there.
        let e = run(&fake, &out, "signer-key").unwrap_err();
        assert!(e.contains("there already"), "{e}");
        // A stand-in that fails: refused with what it said, and nothing left.
        let failing = creds.join("failing");
        fs::write(
            &failing,
            "#!/bin/sh\ncat >/dev/null; echo no TPM >&2; exit 1\n",
        )
        .unwrap();
        fs::set_permissions(&failing, fs::Permissions::from_mode(0o755)).unwrap();
        let other = store.join("signer-key-next.cred");
        let e = run(&failing, &other, "signer-key-next").unwrap_err();
        assert!(e.contains("no TPM"), "{e}");
        let left: Vec<_> = fs::read_dir(&store)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("signer-key.cred")]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_warning_says_not_sealed_and_why() {
        assert!(unsealed_warning(false).starts_with("signer key NOT sealed: this host has no TPM"));
        assert!(unsealed_warning(false).contains("full-disk encryption"));
        assert!(unsealed_warning(true).starts_with("signer key NOT sealed"));
        assert_eq!(credential_name(), "signer-key");
    }
}
