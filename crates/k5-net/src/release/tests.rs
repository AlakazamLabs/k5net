//! A release's manifest and signature, and what an upgrade judges of them (the Kessel
//! release review's conditions 2, 3 and 4 at the package's level).

use super::*;

const P: k5p_crypto::RustCrypto = k5p_crypto::RustCrypto;

fn scratch(name: &str) -> std::path::PathBuf {
    let mut n = [0u8; 4];
    crate::random::os_random(&mut n).unwrap();
    let d = std::env::temp_dir().join(format!("k5release-{name}-{}", hex::encode(&n)));
    fs::create_dir_all(&d).unwrap();
    d
}

fn test_key() -> HybridSecret {
    HybridSecret::from_seed(&P, &TEST_SEED).unwrap()
}

/// A package of two files, signed by the test key.
fn package(name: &str) -> std::path::PathBuf {
    let d = scratch(name);
    fs::write(d.join("k5net"), b"the program").unwrap();
    fs::create_dir_all(d.join("units")).unwrap();
    fs::write(d.join("units/k5net.service"), b"[Unit]").unwrap();
    sign_dir(&P, &d, &test_key(), "abc123", true).unwrap();
    d
}

fn test_keys() -> Vec<(KeyKind, HybridPublic)> {
    trusted(&P, true).unwrap()
}

/// Signed and checked: the manifest lists both files with their hashes and this
/// program's version, host and formats; the test key is trusted on a test network
/// alone.
#[test]
fn a_signed_package_checks_and_the_test_key_is_a_test_networks() {
    let d = package("ok");
    let (m, kind) = check_dir(&P, &d, &test_keys()).unwrap();
    assert_eq!(kind, KeyKind::Test);
    assert_eq!(m.target, own_target());
    assert_eq!(m.formats, own_formats());
    assert_eq!(
        m.files.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        ["k5net", "units/k5net.service"]
    );
    // Not a test network: the test key is not trusted, and a test-key package is
    // judged out.
    assert!(
        trusted(&P, false)
            .unwrap()
            .iter()
            .all(|(k, _)| *k != KeyKind::Test)
    );
    let why = check_dir(&P, &d, &trusted(&P, false).unwrap()).unwrap_err();
    assert!(why.contains("trusts no release key"), "{why}");
    let why = judge(Version(0, 0, 0), &m, KeyKind::Test, false, &[]).unwrap_err();
    assert!(why.contains("test network only"), "{why}");
    let _ = fs::remove_dir_all(&d);
}

/// Condition 2: both signatures must verify under the label: a signature with only its
/// Ed25519 part valid, one with only its ML-DSA part valid, one under another label, and
/// one by another key are refused.
#[test]
fn both_signatures_and_the_label_are_required() {
    let d = package("sig");
    let text = fs::read(d.join(MANIFEST)).unwrap();
    let good = fs::read(d.join(SIGNATURE)).unwrap();
    let refused = |sig: &[u8], what: &str| {
        fs::write(d.join(SIGNATURE), sig).unwrap();
        let why = check_dir(&P, &d, &test_keys()).unwrap_err();
        assert!(why.contains("does not verify"), "{what}: {why}");
    };
    let mut ed_only = good.clone();
    ed_only[64 + 100] ^= 1;
    refused(&ed_only, "the ML-DSA part changed");
    let mut mldsa_only = good.clone();
    mldsa_only[10] ^= 1;
    refused(&mldsa_only, "the Ed25519 part changed");
    let other_label = test_key()
        .sign(b"k5net releasf", &text, Rnd::fresh(&mut crate::tools::Os))
        .unwrap();
    refused(&other_label[..], "another label");
    let other_key = HybridSecret::from_seed(&P, &[0x6c; 32])
        .unwrap()
        .sign(LABEL, &text, Rnd::fresh(&mut crate::tools::Os))
        .unwrap();
    refused(&other_key[..], "another key");
    fs::write(d.join(SIGNATURE), &good).unwrap();
    check_dir(&P, &d, &test_keys()).unwrap();
    let _ = fs::remove_dir_all(&d);
}

/// Condition 3: the package is exactly the manifest. Each of these is refused: a file the
/// manifest does not list; a listed file changed; a listed file missing; a link; a FIFO
/// (not a regular file, as a device is not); a setuid file; a setgid file; a package for
/// another host; and a manifest that names an absolute or `..` path.
#[test]
fn a_package_is_exactly_its_manifest() {
    let refused = |name: &str, change: &dyn Fn(&Path), says: &str| {
        let d = package(name);
        change(&d);
        let why = check_dir(&P, &d, &test_keys()).unwrap_err();
        assert!(why.contains(says), "{name}: {why}");
        let _ = fs::remove_dir_all(&d);
    };
    refused(
        "extra",
        &|d| fs::write(d.join("units/extra"), b"x").unwrap(),
        "does not list",
    );
    refused(
        "changed",
        &|d| fs::write(d.join("k5net"), b"another program").unwrap(),
        "SHA-256 is not",
    );
    refused(
        "missing",
        &|d| fs::remove_file(d.join("units/k5net.service")).unwrap(),
        "not in the package",
    );
    refused(
        "link",
        &|d| std::os::unix::fs::symlink("/etc/passwd", d.join("passwd")).unwrap(),
        "not a regular file",
    );
    refused(
        "fifo",
        &|d| {
            let ok = std::process::Command::new("mkfifo")
                .arg(d.join("pipe"))
                .status()
                .unwrap()
                .success();
            assert!(ok, "mkfifo");
        },
        "not a regular file",
    );
    // The compute nodes' test user may set neither bit on a file (EPERM): the rule
    // itself, which `walk` applies to every file's mode, for each bit and both.
    for mode in [0o4755, 0o2755, 0o6755, 0o4700] {
        let why = special_bits("k5net", mode).unwrap_err();
        assert!(why.contains("setuid or setgid"), "{mode:o}: {why}");
    }
    special_bits("k5net", 0o755).unwrap();
    // Another host: a manifest of this package's files, its target another, signed.
    refused(
        "target",
        &|d| {
            let mut m = Manifest::decode(&fs::read_to_string(d.join(MANIFEST)).unwrap()).unwrap();
            m.target = "windows-x86_64".into();
            let text = m.encode();
            let sig = test_key()
                .sign(LABEL, text.as_bytes(), Rnd::fresh(&mut crate::tools::Os))
                .unwrap();
            fs::write(d.join(MANIFEST), &text).unwrap();
            fs::write(d.join(SIGNATURE), &sig[..]).unwrap();
        },
        "not this host",
    );
    // Paths: refused by the manifest's reader, signed or not.
    for bad in [
        "/etc/k5net",
        "../k5net",
        "a/../b",
        "a//b",
        "./k5net",
        MANIFEST,
        SIGNATURE,
    ] {
        assert!(safe_path(bad).is_err(), "{bad}");
        let text = format!(
            "{MAGIC}\nversion 1.0.0\ncommit ab\ntarget {}\nrollback yes\nfile {} {bad}\n",
            own_target(),
            hex::encode(&[0u8; 32])
        );
        assert!(Manifest::decode(&text).is_err(), "{bad}");
    }
}

/// The manifest is read in its one written form only: each line in order, nothing
/// twice, a format that reads what it writes.
#[test]
fn a_manifest_is_read_in_its_one_form() {
    let d = package("form");
    let text = fs::read_to_string(d.join(MANIFEST)).unwrap();
    let m = Manifest::decode(&text).unwrap();
    assert_eq!(m.encode(), text);
    let swapped = text.replacen("commit abc123\ntarget", "target", 1);
    assert!(Manifest::decode(&swapped).is_err());
    let twice = format!("{text}{}", text.lines().last().unwrap());
    assert!(
        Manifest::decode(&format!("{twice}\n")).is_err(),
        "a file twice"
    );
    let mut odd = m.clone();
    odd.formats[0].writes = odd.formats[0].reads_to + 1;
    assert!(
        Manifest::decode(&odd.encode()).is_err(),
        "writes what it can't read"
    );
    assert!(Manifest::decode(&text.replace("rollback yes", "rollback maybe")).is_err());
    let _ = fs::remove_dir_all(&d);
}

/// Condition 4, and k5net's format ruling: newer only (an older or the same version is
/// refused); the new program must read every file on disk; a release marked "no
/// automatic rollback" is said; and a rollback runs only if the previous version reads
/// the formats now on disk.
#[test]
fn newer_only_formats_read_and_a_rollback_only_where_it_reads() {
    let d = package("judge");
    let (mut m, kind) = check_dir(&P, &d, &test_keys()).unwrap();
    m.version = Version(1, 2, 3);
    for current in [Version(1, 2, 3), Version(1, 2, 4), Version(2, 0, 0)] {
        let why = judge(current, &m, kind, true, &[]).unwrap_err();
        assert!(why.contains("not newer"), "{why}");
    }
    let older = Version(1, 2, 2);
    let disk: Vec<(String, u8)> = own_formats()
        .iter()
        .map(|f| (f.name.clone(), f.writes))
        .collect();
    assert_eq!(
        judge(older, &m, kind, true, &disk).unwrap(),
        Judged { no_rollback: false }
    );
    let unread = vec![("state".to_string(), 9u8)];
    let why = judge(older, &m, kind, true, &unread).unwrap_err();
    assert!(why.contains("does not read this machine's state"), "{why}");
    let mut none = m.clone();
    none.rollback = false;
    assert_eq!(
        judge(older, &none, kind, true, &disk).unwrap(),
        Judged { no_rollback: true }
    );
    // The rollback: the previous program reads state version 1 only; the new one wrote 2.
    let mut previous = own_formats();
    previous[0].reads_from = 1;
    previous[0].reads_to = 1;
    previous[0].writes = 1;
    rollback_reads(&previous, &[("state".into(), 1)]).unwrap();
    let why = rollback_reads(&previous, &[("state".into(), 2)]).unwrap_err();
    assert!(why.contains("no automatic rollback"), "{why}");
    let why = rollback_reads(&previous, &[("unknown".into(), 1)]).unwrap_err();
    assert!(why.contains("no automatic rollback"), "{why}");
    let _ = fs::remove_dir_all(&d);
}

/// The ruling's test: this program's formats are the versions its readers and writers
/// use, each writes what it reads, and a manifest made here carries exactly them.
#[test]
fn the_programs_formats_are_its_manifests() {
    let formats = own_formats();
    let writes = |name: &str| formats.iter().find(|f| f.name == name).unwrap().writes;
    assert_eq!(writes("state"), k5node::files::VERSION);
    assert_eq!(writes("key-file"), crate::keyfile::VERSION);
    assert_eq!(writes("signing-key"), crate::node::run::KEY_FILE_VERSION);
    assert_eq!(writes("approver-key"), crate::tools::approver::KEY_VERSION);
    assert_eq!(writes("standby"), crate::tools::standby::VERSION);
    assert_eq!(
        writes("transport-secret"),
        crate::tools::handover::SECRET_VERSION
    );
    for f in &formats {
        assert!(f.reads(f.writes), "{} does not read what it writes", f.name);
    }
    let d = package("formats");
    let m = Manifest::decode(&fs::read_to_string(d.join(MANIFEST)).unwrap()).unwrap();
    assert_eq!(m.formats, formats);
    let _ = fs::remove_dir_all(&d);
}

/// Versions: `major.minor.patch` exactly, ordered by number.
#[test]
fn versions_are_three_numbers_in_order() {
    assert_eq!(Version::parse("0.10.2").unwrap(), Version(0, 10, 2));
    assert!(Version(0, 10, 2) > Version(0, 9, 30));
    for bad in ["1.2", "1.2.3.4", "1.2.x", "", "1..2", "-1.2.3", "1.2.3 "] {
        assert!(Version::parse(bad).is_err(), "{bad}");
    }
    Version::parse(own_version()).unwrap();
}

/// The compiled-in release key file reads (`none` until the ceremony).
#[test]
fn the_release_key_file_reads() {
    release_key().unwrap();
}

/// A package of one file signed by `key`, with `chain` in its manifest.
fn chained(name: &str, key: &HybridSecret, chain: &[KeyStatement]) -> std::path::PathBuf {
    let d = scratch(name);
    fs::write(d.join("k5net"), b"the program").unwrap();
    sign_dir_with(&P, &d, key, "abc123", true, chain).unwrap();
    d
}

fn key(n: u8) -> HybridSecret {
    HybridSecret::from_seed(&P, &[n; 32]).unwrap()
}

/// The key-statement chain (the release review's key replacement): a release signed by
/// another key than the build's is taken only through statements from the build's key,
/// each signed by the one before under "k5net release key": a chain of one and of two
/// are taken; a link signed by another key is refused; a statement signed under the
/// release's label is refused, and a release signed under the statements' label too; a
/// release by another key with no chain is refused. Nothing of a chain is kept.
#[test]
fn a_release_key_is_replaced_through_a_chain_of_statements() {
    let (k1, k2, k3) = (key(0x71), key(0x72), key(0x73));
    // One: the test key names K1; the release is K1's.
    let s1 = key_statement(&test_key(), k1.public()).unwrap();
    let d = chained("chain1", &k1, std::slice::from_ref(&s1));
    let (m, kind) = check_dir(&P, &d, &test_keys()).unwrap();
    assert_eq!((m.keys.len(), kind), (1, KeyKind::Test));
    let _ = fs::remove_dir_all(&d);
    // Two: test key, K1, K2.
    let s2 = key_statement(&k1, k2.public()).unwrap();
    let d = chained("chain2", &k2, &[s1.clone(), s2.clone()]);
    check_dir(&P, &d, &test_keys()).unwrap();
    let _ = fs::remove_dir_all(&d);
    // A broken link: K2 named by K3, not by K1.
    let forged = key_statement(&k3, k2.public()).unwrap();
    let d = chained("broken", &k2, &[s1.clone(), forged]);
    let why = check_dir(&P, &d, &test_keys()).unwrap_err();
    assert!(why.contains("key statement 2 does not verify"), "{why}");
    let _ = fs::remove_dir_all(&d);
    // A statement signed under the release's label.
    let wrong = KeyStatement {
        key: k1.public().clone(),
        sig: test_key()
            .sign(
                LABEL,
                &key_bytes(k1.public()),
                Rnd::fresh(&mut crate::tools::Os),
            )
            .unwrap(),
    };
    let d = chained("label", &k1, &[wrong]);
    let why = check_dir(&P, &d, &test_keys()).unwrap_err();
    assert!(why.contains("key statement 1 does not verify"), "{why}");
    let _ = fs::remove_dir_all(&d);
    // The reverse: a release signed under the statements' label, by the right key.
    let d = chained("reverse", &k1, std::slice::from_ref(&s1));
    let text = fs::read(d.join(MANIFEST)).unwrap();
    let sig = k1
        .sign(KEY_LABEL, &text, Rnd::fresh(&mut crate::tools::Os))
        .unwrap();
    fs::write(d.join(SIGNATURE), &sig[..]).unwrap();
    let why = check_dir(&P, &d, &test_keys()).unwrap_err();
    assert!(
        why.contains("does not verify under a key this build trusts"),
        "{why}"
    );
    let _ = fs::remove_dir_all(&d);
    // Another key, no chain.
    let d = chained("nochain", &k1, &[]);
    let why = check_dir(&P, &d, &test_keys()).unwrap_err();
    assert!(
        why.contains("does not verify under a key this build trusts"),
        "{why}"
    );
    let _ = fs::remove_dir_all(&d);
    // A chain whose last key is not the signer's: not written.
    let d = scratch("mismatch");
    fs::write(d.join("k5net"), b"p").unwrap();
    let why = sign_dir_with(&P, &d, &k2, "ab", true, std::slice::from_ref(&s1)).unwrap_err();
    assert!(why.contains("another key"), "{why}");
    let _ = fs::remove_dir_all(&d);
}

/// What a person reads of the build's release keys: none until the ceremony (this
/// build's release-key.public), and, a test build, the test key.
#[test]
fn the_build_says_its_release_keys() {
    let said = keys_said(&P);
    assert!(said.starts_with("release key: none"), "{said}");
    assert!(said.contains("TEST key"), "{said}");
}

/// The chain by the command line, as a release manager makes it: `release public` of the
/// next key, `release key-statement` by the key before, `release sign --chain`, and
/// `release check` names the build's key and the chain's end.
#[test]
fn the_command_line_makes_and_signs_through_a_chain() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = scratch("cli-chain");
    let k1_file = d.join("k1.key");
    let mut b = vec![1u8];
    b.extend_from_slice(&[0x71; 32]);
    fs::write(&k1_file, &b).unwrap();
    fs::set_permissions(&k1_file, fs::Permissions::from_mode(0o600)).unwrap();
    let run = |args: &[&str]| -> (i32, String, String) {
        // As run.rs passes them: the words after `release`.
        let args: Vec<String> = args.iter().copied().map(String::from).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = main(&args, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    };
    let k = k1_file.to_str().unwrap();
    let (code, public, err) = run(&["public", "--key", k]);
    assert_eq!(code, 0, "{err}");
    assert!(public.starts_with("k5net release key "), "{public}");
    let pub_file = d.join("k1.public");
    fs::write(&pub_file, &public).unwrap();
    let (code, line, err) = run(&[
        "key-statement",
        "--new",
        pub_file.to_str().unwrap(),
        "--test-key",
    ]);
    assert_eq!(code, 0, "{err}");
    let chain_file = d.join("chain");
    fs::write(&chain_file, &line).unwrap();
    let pkg = d.join("pkg");
    fs::create_dir(&pkg).unwrap();
    fs::write(pkg.join("k5net"), b"the program").unwrap();
    let p = pkg.to_str().unwrap();
    let c = chain_file.to_str().unwrap();
    let (code, _, err) = run(&["sign", p, "--commit", "abc123", "--key", k, "--chain", c]);
    assert_eq!(code, 0, "{err}");
    let (code, said, err) = run(&["check", p, "--test-network"]);
    assert_eq!(code, 0, "{err}");
    let fp = crate::tools::fp128(&P, KEY_LABEL, &key_bytes(key(0x71).public()));
    assert!(
        said.contains(&format!(
            "signed by the TEST key through 1 key statement to the key {fp}"
        )),
        "{said}"
    );
    // Off a test network the build trusts no key: refused.
    let (code, _, err) = run(&["check", p]);
    assert_ne!(code, 0, "{err}");
    let _ = fs::remove_dir_all(&d);
}
