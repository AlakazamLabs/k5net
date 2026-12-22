//! The install side, under a scratch root owned by the test's user (the release review's
//! conditions 1, 3 and 6): root-owned paths, the exact-manifest staging, the switch and
//! its rollback, the lock; and keys and state untouched, by their hashes.

use super::*;
use k5control::sig::HybridSecret;

const P: k5p_crypto::RustCrypto = k5p_crypto::RustCrypto;

/// A scratch root with `usr/local/lib/k5net` (0755) and `usr/local/bin`, owned by this
/// test's user; and a stand-in state directory with keys, never to be touched.
fn root(name: &str) -> Layout {
    let mut n = [0u8; 4];
    crate::random::os_random(&mut n).unwrap();
    let r = std::env::temp_dir().join(format!("k5install-{name}-{}", crate::hex::encode(&n)));
    for d in ["usr/local/lib/k5net", "usr/local/bin", "var/lib/k5net/keys"] {
        fs::create_dir_all(r.join(d)).unwrap();
    }
    for d in [
        "",
        "usr",
        "usr/local",
        "usr/local/lib",
        "usr/local/lib/k5net",
        "usr/local/bin",
    ] {
        fs::set_permissions(r.join(d), fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(r.join("var/lib/k5net/state"), b"the roster").unwrap();
    fs::write(r.join("var/lib/k5net/keys/device-key"), b"a key").unwrap();
    let owner = fs::metadata(&r).unwrap().uid();
    Layout { root: r, owner }
}

/// Every file under the stand-in state directory, with its hash.
fn state_hashes(l: &Layout) -> Vec<(String, [u8; 32])> {
    let mut out = Vec::new();
    for f in ["var/lib/k5net/state", "var/lib/k5net/keys/device-key"] {
        out.push((f.to_string(), P.hash(&[&fs::read(l.root.join(f)).unwrap()])));
    }
    out
}

/// A package (one folder, `k5net` and a unit) for `commit`, signed by the test key, as a
/// .tar.gz; `extra` changes the folder after signing.
fn tarball(l: &Layout, commit: &str, extra: &dyn Fn(&Path)) -> PathBuf {
    let mut n = [0u8; 4];
    crate::random::os_random(&mut n).unwrap();
    let work = l
        .root
        .join(format!("work-{commit}-{}", crate::hex::encode(&n)));
    let pkg = work.join("k5net-pkg");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(pkg.join("k5net"), format!("program {commit}")).unwrap();
    fs::set_permissions(pkg.join("k5net"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(pkg.join("k5net.service"), b"[Unit]").unwrap();
    let key = HybridSecret::from_seed(&P, &crate::release::TEST_SEED).unwrap();
    crate::release::sign_dir(&P, &pkg, &key, commit, true).unwrap();
    extra(&work);
    let tar = l
        .root
        .join(format!("{commit}-{}.tar.gz", crate::hex::encode(&n)));
    let ok = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&tar)
        .arg("-C")
        .arg(&work)
        .arg(".")
        .status()
        .unwrap()
        .success();
    assert!(ok, "tar");
    tar
}

fn keys() -> Vec<(KeyKind, HybridPublic)> {
    crate::release::trusted(&P, true).unwrap()
}

fn no_staging_left(l: &Layout) -> bool {
    fs::read_dir(l.lib()).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".staging-")
    })
}

/// Staged, installed and switched twice; then switched back: `current` and `previous`
/// name the right versions, the convenience link names `current`, a version is never
/// written over, and the state directory's files are as they were.
#[test]
fn a_version_is_installed_beside_the_old_and_switched_back() {
    let l = root("switch");
    let before = state_hashes(&l);
    let first = install(
        &l,
        stage(&P, &l, &tarball(&l, "aaaa1111", &|_| {}), &keys()).unwrap(),
    )
    .unwrap();
    switch(&l, &first).unwrap();
    assert_eq!(fs::read_link(l.current()).unwrap(), first);
    assert!(
        fs::symlink_metadata(l.previous()).is_err(),
        "no previous yet"
    );
    assert_eq!(
        fs::read_link(l.bin_link()).unwrap(),
        l.current().join("k5net")
    );
    let second = install(
        &l,
        stage(&P, &l, &tarball(&l, "bbbb2222", &|_| {}), &keys()).unwrap(),
    )
    .unwrap();
    switch(&l, &second).unwrap();
    assert_eq!(fs::read_link(l.current()).unwrap(), second);
    assert_eq!(fs::read_link(l.previous()).unwrap(), first);
    assert_eq!(fs::read(second.join("k5net")).unwrap(), b"program bbbb2222");
    // The same version again: never over the one installed.
    let why = install(
        &l,
        stage(&P, &l, &tarball(&l, "bbbb2222", &|_| {}), &keys()).unwrap(),
    )
    .unwrap_err();
    assert!(why.contains("never written over"), "{why}");
    assert!(no_staging_left(&l));
    assert_eq!(switch_back(&l).unwrap(), first);
    assert_eq!(fs::read_link(l.current()).unwrap(), first);
    check_tree(&l).unwrap();
    assert_eq!(state_hashes(&l), before, "the state directory was touched");
    let _ = fs::remove_dir_all(&l.root);
}

/// Condition 1: a directory writable by anyone but its owner is refused: the versions'
/// directory, a version directory, a file in one.
#[test]
fn a_directory_writable_by_others_is_refused() {
    let l = root("owned");
    let v = install(
        &l,
        stage(&P, &l, &tarball(&l, "cccc3333", &|_| {}), &keys()).unwrap(),
    )
    .unwrap();
    check_tree(&l).unwrap();
    fs::set_permissions(&v, fs::Permissions::from_mode(0o775)).unwrap();
    let why = check_tree(&l).unwrap_err();
    assert!(why.contains("writable by others"), "{why}");
    let why = switch(&l, &v).unwrap_err();
    assert!(why.contains("writable by others"), "{why}");
    fs::set_permissions(&v, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(v.join("k5net"), fs::Permissions::from_mode(0o757)).unwrap();
    assert!(check_tree(&l).unwrap_err().contains("writable by others"));
    fs::set_permissions(v.join("k5net"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(l.lib(), fs::Permissions::from_mode(0o777)).unwrap();
    let why = stage(&P, &l, &tarball(&l, "dddd4444", &|_| {}), &keys())
        .err()
        .unwrap();
    assert!(why.contains("writable by others"), "{why}");
    // Another owner: what root would run, chosen by someone else.
    let other = Layout {
        owner: l.owner + 1,
        ..l.clone()
    };
    fs::set_permissions(l.lib(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(check_tree(&other).unwrap_err().contains("owned by uid"));
    let _ = fs::remove_dir_all(&l.root);
}

/// Condition 3: the staged package must be exactly its manifest, and one folder: an
/// unlisted file, a link, two folders, and a package signed by no trusted key are
/// refused, and leave no staging directory.
#[test]
fn a_staged_package_is_exactly_its_manifest_or_nothing_is_left() {
    let l = root("stage");
    let refused = |tar: PathBuf, keys: &[(KeyKind, HybridPublic)], says: &str| {
        let why = stage(&P, &l, &tar, keys).err().unwrap();
        assert!(why.contains(says), "{says:?}: {why}");
        assert!(no_staging_left(&l), "{says}: a staging directory left");
    };
    refused(
        tarball(&l, "e1", &|w| {
            fs::write(w.join("k5net-pkg/extra"), b"x").unwrap()
        }),
        &keys(),
        "does not list",
    );
    refused(
        tarball(&l, "e2", &|w| {
            std::os::unix::fs::symlink("/etc/passwd", w.join("k5net-pkg/passwd")).unwrap()
        }),
        &keys(),
        "not a regular file",
    );
    refused(
        tarball(&l, "e3", &|w| fs::create_dir_all(w.join("second")).unwrap()),
        &keys(),
        "not one folder",
    );
    refused(
        tarball(&l, "e4", &|_| {}),
        &crate::release::trusted(&P, false).unwrap(),
        "trusts no release key",
    );
    let _ = fs::remove_dir_all(&l.root);
}

/// Condition 6: one upgrade at a time: while one holds the lock a second is refused;
/// once it is let go, the next takes it. The release is waited for, bounded at 5 s: a
/// child process that another test thread starts in that instant shares the lock's open
/// file until it runs its program, and the lock is free only when it has (macOS: about
/// 1 ms, in 2 of 60 runs of the whole suite; never with this test alone).
#[test]
fn one_upgrade_at_a_time() {
    let l = root("lock");
    let held = lock(&l).unwrap();
    let why = lock(&l).err().unwrap();
    assert!(why.contains("another upgrade"), "{why}");
    drop(held);
    let start = std::time::Instant::now();
    let again = loop {
        match lock(&l) {
            Ok(lock) => break lock,
            Err(why) if start.elapsed() < std::time::Duration::from_secs(5) => {
                assert!(why.contains("another upgrade"), "{why}");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(why) => panic!("the lock still held 5 s after it was let go: {why}"),
        }
    };
    drop(again);
    let _ = fs::remove_dir_all(&l.root);
}

/// Adopting a v0.1 install: the program at `/usr/local/bin/k5net` is copied into a
/// version directory of its own and checked; `current` names it; the program's path
/// becomes the convenience link to `current/k5net` and still runs the same bytes; a
/// second adopt does nothing; one whose program is writable by others is refused; and
/// keys and state are untouched. Then an ordinary upgrade from it.
#[test]
fn a_v0_1_install_is_adopted_by_the_tool() {
    let l = root("adopt");
    let before = state_hashes(&l);
    fs::remove_dir_all(l.lib()).unwrap();
    let bin = l.bin_link();
    fs::write(&bin, b"the v0.1 program").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o775)).unwrap();
    let old = crate::release::Version(0, 1, 0);
    let why = adopt(&P, &l, old).unwrap_err();
    assert!(why.contains("writable by others"), "{why}");
    assert!(
        fs::symlink_metadata(l.lib()).is_err(),
        "nothing made on a refusal"
    );
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let dir = adopt(&P, &l, old).unwrap();
    assert!(
        dir.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("0.1.0-adopted-")
    );
    assert_eq!(fs::read_link(l.current()).unwrap(), dir);
    assert_eq!(fs::read_link(&bin).unwrap(), l.current().join("k5net"));
    assert_eq!(
        fs::read(&bin).unwrap(),
        b"the v0.1 program",
        "the same program runs"
    );
    check_tree(&l).unwrap();
    let why = adopt(&P, &l, old).unwrap_err();
    assert!(why.contains("adopted"), "{why}");
    // An ordinary upgrade from the adopted install, and back.
    let new = install(
        &l,
        stage(&P, &l, &tarball(&l, "ffff6666", &|_| {}), &keys()).unwrap(),
    )
    .unwrap();
    switch(&l, &new).unwrap();
    assert_eq!(fs::read_link(l.previous()).unwrap(), dir);
    assert_eq!(fs::read(&bin).unwrap(), b"program ffff6666");
    assert_eq!(switch_back(&l).unwrap(), dir);
    assert_eq!(fs::read(&bin).unwrap(), b"the v0.1 program");
    assert_eq!(state_hashes(&l), before, "the state directory was touched");
    let _ = fs::remove_dir_all(&l.root);
}

/// Condition 1: every unit the package ships starts k5net through the root-owned
/// `current` link, never through `/usr/local/bin` (a user's on many Macs).
#[test]
fn the_units_start_k5net_through_current() {
    for (name, unit) in [
        ("k5net.service", include_str!("../units/k5net.service")),
        (
            "k5net-signer.service",
            include_str!("../units/k5net-signer.service"),
        ),
        (
            "dev.k5net.daemon.plist",
            include_str!("../units/dev.k5net.daemon.plist"),
        ),
    ] {
        assert!(
            unit.contains("/usr/local/lib/k5net/current/k5net"),
            "{name} does not start current/k5net"
        );
        assert!(
            !unit.contains("/usr/local/bin/k5net"),
            "{name} starts k5net through /usr/local/bin"
        );
    }
}
