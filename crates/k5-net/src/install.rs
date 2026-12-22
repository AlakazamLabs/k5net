//! The install side of an upgrade (milestone 6; the release review's
//! conditions 1, 3 and 6): where versions live, the staging of a package, the switch,
//! and the lock.
//!
//! **Where** ([`Layout`]): each version in a directory of its own under
//! `/usr/local/lib/k5net/` (`<version>-<commit>`, never written over); `current`, a link
//! to the one that runs, which the service units start (never `/usr/local/bin`, which on
//! many Macs is a user's); `previous`, a link to the one before it, the rollback's target;
//! `/usr/local/bin/k5net`, a convenience link to `current/k5net` for a person's shell.
//! Every directory and link of it is root's and writable by root alone, or nothing is
//! done ([`check_owned`]).
//!
//! **Staging** ([`stage`]): the package is unpacked by `tar` into a fresh directory of
//! its own (0700) beside the versions, and must be exactly its manifest
//! ([`crate::release::check_dir`]): one package folder, every file listed with its hash,
//! nothing else, no link, device, setuid or setgid. Nothing switches until all of it
//! passes; a package that fails leaves nothing behind.
//!
//! **The switch** ([`switch`]): `previous` is pointed at what `current` names, then
//! `current` at the new version, each by a new link renamed over the old (one atomic
//! step each). [`switch_back`] points `current` at `previous`.
//!
//! **One upgrade at a time** ([`lock`]): an exclusive lock on `upgrade.lock`, held by the
//! upgrade and then by its watcher until the outcome; a second upgrade meanwhile is
//! refused.
//!
//! Keys and state are never touched: nothing here reads or writes under the state
//! directory, `keys/` or a credential store.

use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use k5control::state::HybridPublic;
use k5p_crypto::Provider;

use crate::release::{KeyKind, Manifest};

/// Where an upgrade's files are, from a root (`/` in the program; a scratch directory in
/// a test), and whose they must be (root's, uid 0, in the program).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The root the paths are under.
    pub root: PathBuf,
    /// The owner every directory and link must have.
    pub owner: u32,
}

impl Layout {
    /// The system's: under `/`, root's.
    pub fn system() -> Layout {
        Layout {
            root: PathBuf::from("/"),
            owner: 0,
        }
    }

    /// `/usr/local/lib/k5net`: the versions, `current`, `previous`, the lock.
    pub fn lib(&self) -> PathBuf {
        self.root.join("usr/local/lib/k5net")
    }

    /// The link the service units start k5net through.
    pub fn current(&self) -> PathBuf {
        self.lib().join("current")
    }

    /// The link to the version before `current`: the rollback's target.
    pub fn previous(&self) -> PathBuf {
        self.lib().join("previous")
    }

    /// `/usr/local/bin/k5net`: a convenience link for a person's shell.
    pub fn bin_link(&self) -> PathBuf {
        self.root.join("usr/local/bin/k5net")
    }

    /// The lock an upgrade and its watcher hold.
    pub fn lock_file(&self) -> PathBuf {
        self.lib().join("upgrade.lock")
    }

    /// The upgrades' log (one line each, and the outcome).
    pub fn log_file(&self) -> PathBuf {
        self.root.join("var/log/k5net/upgrade.log")
    }

    /// The directory of a version: `<version>-<the commit's first 12 digits>`.
    pub fn version_dir(&self, m: &Manifest) -> PathBuf {
        let commit = &m.commit[..m.commit.len().min(12)];
        self.lib().join(format!("{}-{commit}", m.version))
    }
}

/// `path` (not followed if a link) is the layout's owner's and writable by its owner alone
/// (the release review's condition 1: anyone else who could write it could choose what root
/// runs).
pub fn check_owned(layout: &Layout, path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.uid() != layout.owner {
        return Err(format!(
            "{}: owned by uid {}, not {}: nothing is upgraded",
            path.display(),
            meta.uid(),
            layout.owner
        ));
    }
    if !meta.file_type().is_symlink() && meta.permissions().mode() & 0o022 != 0 {
        return Err(format!(
            "{}: writable by others than its owner (mode {:o}): nothing is upgraded",
            path.display(),
            meta.permissions().mode() & 0o7777
        ));
    }
    Ok(())
}

/// Every directory, file and link of the layout that exists: its owner's, writable by its
/// owner alone; the version directories with every file in them.
pub fn check_tree(layout: &Layout) -> Result<(), String> {
    let lib = layout.lib();
    check_owned(layout, &lib)?;
    for e in fs::read_dir(&lib).map_err(|e| format!("{}: {e}", lib.display()))? {
        let e = e.map_err(|e| format!("{}: {e}", lib.display()))?;
        let path = e.path();
        check_owned(layout, &path)?;
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_dir() {
            for f in fs::read_dir(&path).map_err(|e| format!("{}: {e}", path.display()))? {
                let f = f.map_err(|e| format!("{}: {e}", path.display()))?;
                check_owned(layout, &f.path())?;
            }
        }
    }
    Ok(())
}

/// The upgrade's lock, held until dropped.
pub struct Lock {
    _file: fs::File,
}

/// Takes the upgrade's lock, or says another upgrade is being judged (the release review's
/// condition 6).
pub fn lock(layout: &Layout) -> Result<Lock, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let path = layout.lock_file();
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(Lock { _file: file }),
        Err(fs::TryLockError::WouldBlock) => Err(
            "another upgrade is being judged (its watcher holds the lock): nothing was done".into(),
        ),
        Err(fs::TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
    }
}

/// A package unpacked and checked: its folder, its manifest, and which key signed it.
pub struct Staged {
    /// The staging directory (removed when the version is installed, or on refusal).
    pub dir: PathBuf,
    /// The package's folder in it.
    pub package: PathBuf,
    /// Its manifest.
    pub manifest: Manifest,
    /// The key that signed it.
    pub kind: KeyKind,
}

/// Unpacks `tarball` with `tar` into a fresh staging directory beside the versions (0700)
/// and checks it is exactly its manifest, signed by a key `keys` holds (the release review's
/// condition 3). On any refusal the staging directory is removed and nothing else changed.
pub fn stage<P: Provider>(
    p: &P,
    layout: &Layout,
    tarball: &Path,
    keys: &[(KeyKind, HybridPublic)],
) -> Result<Staged, String> {
    let lib = layout.lib();
    check_owned(layout, &lib)?;
    let mut n = [0u8; 8];
    crate::random::os_random(&mut n).map_err(|e| format!("the generator: {e}"))?;
    let dir = lib.join(format!(".staging-{}", crate::hex::encode(&n)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let staged = unpack_and_check(p, &dir, tarball, keys);
    if staged.is_err() {
        let _ = fs::remove_dir_all(&dir);
    }
    staged
}

fn unpack_and_check<P: Provider>(
    p: &P,
    dir: &Path,
    tarball: &Path,
    keys: &[(KeyKind, HybridPublic)],
) -> Result<Staged, String> {
    let out = std::process::Command::new("tar")
        .arg("-xzf")
        .arg(tarball)
        .arg("-C")
        .arg(dir)
        .arg("--no-same-owner")
        .output()
        .map_err(|e| format!("tar: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{}: tar could not unpack it: {}",
            tarball.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let entries: Vec<fs::DirEntry> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let [only] = &entries[..] else {
        return Err("the package is not one folder".into());
    };
    let package = only.path();
    let meta = fs::symlink_metadata(&package).map_err(|e| format!("{}: {e}", package.display()))?;
    if !meta.is_dir() {
        return Err("the package is not one folder".into());
    }
    let (manifest, kind) = crate::release::check_dir(p, &package, keys)?;
    Ok(Staged {
        dir: dir.to_path_buf(),
        package,
        manifest,
        kind,
    })
}

/// Moves a staged package into its version directory (never over one that exists), made
/// writable by its owner alone; the staging directory goes. The version directory.
pub fn install(layout: &Layout, staged: Staged) -> Result<PathBuf, String> {
    let to = layout.version_dir(&staged.manifest);
    if fs::symlink_metadata(&to).is_ok() {
        let _ = fs::remove_dir_all(&staged.dir);
        return Err(format!(
            "{} exists: a version is never written over",
            to.display()
        ));
    }
    let moved = (|| -> Result<(), String> {
        for e in fs::read_dir(&staged.package).map_err(|e| e.to_string())? {
            let path = e.map_err(|e| e.to_string())?.path();
            let mode = fs::metadata(&path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode & 0o755))
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        fs::set_permissions(&staged.package, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        fs::rename(&staged.package, &to).map_err(|e| format!("{}: {e}", to.display()))
    })();
    let _ = fs::remove_dir_all(&staged.dir);
    moved?;
    Ok(to)
}

/// Points `link` at `target` in one step: a new link beside it, renamed over it.
fn relink(link: &Path, target: &Path) -> Result<(), String> {
    let tmp = link.with_extension("new");
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, link).map_err(|e| format!("{}: {e}", link.display()))
}

/// Makes `version` the one that runs: `previous` names what `current` named (if
/// anything), then `current` names `version`; the convenience link is made if missing.
pub fn switch(layout: &Layout, version: &Path) -> Result<(), String> {
    check_owned(layout, version)?;
    if let Ok(old) = fs::read_link(layout.current()) {
        relink(&layout.previous(), &old)?;
    }
    relink(&layout.current(), version)?;
    let bin = layout.bin_link();
    if fs::symlink_metadata(&bin).is_err()
        && let Some(parent) = bin.parent()
        && parent.is_dir()
    {
        std::os::unix::fs::symlink(layout.current().join("k5net"), &bin)
            .map_err(|e| format!("{}: {e}", bin.display()))?;
    }
    Ok(())
}

/// The rollback's switch: `current` names what `previous` names.
pub fn switch_back(layout: &Layout) -> Result<PathBuf, String> {
    let to = fs::read_link(layout.previous())
        .map_err(|e| format!("{}: {e}: no previous version", layout.previous().display()))?;
    check_owned(layout, &to)?;
    relink(&layout.current(), &to)?;
    Ok(to)
}

/// Adopts a v0.1 install (by the tool, with the same checks): the program
/// at `/usr/local/bin/k5net`, a regular file of the owner's and writable by its owner
/// alone, is copied (never moved: the running daemon keeps its file) into a version
/// directory of its own, `<old version>-adopted-<the first 12 digits of its SHA-256>`; the
/// copy is checked byte for byte; `current` is pointed at it; then `/usr/local/bin/k5net`
/// becomes the convenience link, in one step. Adopted already (the link is there): said,
/// nothing done. Keys and state are not touched. The version directory.
pub fn adopt<P: Provider>(
    p: &P,
    layout: &Layout,
    old_version: crate::release::Version,
) -> Result<PathBuf, String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let bin = layout.bin_link();
    let meta = fs::symlink_metadata(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{} is a link already: this install is adopted (nothing done)",
            bin.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("{}: not the program's file", bin.display()));
    }
    check_owned(layout, &bin)?;
    let lib = layout.lib();
    if fs::symlink_metadata(&lib).is_err() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&lib)
            .map_err(|e| format!("{}: {e}", lib.display()))?;
    }
    check_tree(layout)?;
    let bytes = fs::read(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
    let sha = p.hash(&[&bytes]);
    let dir = lib.join(format!(
        "{old_version}-adopted-{}",
        &crate::hex::encode(&sha)[..12]
    ));
    if fs::symlink_metadata(&dir).is_ok() {
        return Err(format!(
            "{} exists: a version is never written over",
            dir.display()
        ));
    }
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let copy = dir.join("k5net");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&copy)
        .map_err(|e| format!("{}: {e}", copy.display()))?;
    f.write_all(&bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", copy.display()))?;
    drop(f);
    let back = fs::read(&copy).map_err(|e| format!("{}: {e}", copy.display()))?;
    if p.hash(&[&back]) != sha {
        let _ = fs::remove_dir_all(&dir);
        return Err(format!(
            "{}: the copy is not the program: nothing adopted",
            copy.display()
        ));
    }
    switch(layout, &dir)?;
    // The program's file becomes the convenience link, in one step.
    relink(&bin, &layout.current().join("k5net"))?;
    Ok(dir)
}

#[cfg(test)]
mod tests;
