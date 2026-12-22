//! The Mac approver's Enclave work through its helper: the k5net program run again as
//! `k5net __enclave-helper` (tools::approver's HELPER_COMMAND), one request in, one
//! answer out (k5-enclave's `asuser` and `frame`).
//!
//! - Every system: the real program answers through the frame, refuses what is no
//!   request, and (where there is no Enclave) says so, typed.
//! - macOS with the test-only access controls (`dev-approver-test`; the compute Macs have
//!   an Enclave and no Touch ID): a key made, restored and judged, signing what
//!   verifies, and opening what was sealed to it, all through the helper; and the
//!   Enclave's own errors come back typed. Run as the node's user, the helper runs as
//!   that user too. **Run as root** (`sudo`, from the user at the screen), the helper is
//!   what `enclave_runner` gives: a child of the sudo user, who answers with that uid;
//!   and the approver's own commands make their files root's, 0600, while the Enclave
//!   work runs as the user.

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use k5enclave::Error;
use k5enclave::asuser::{Child, Runner};
use k5enclave::frame::{Answer, Request, read_frame};
use k5net_daemon::tools::approver::HELPER_COMMAND;

/// The k5net program: the one `K5NET_TEST_HELPER` names (scripts/enclave-root-run.sh
/// sets it for binaries built on another machine), else the one cargo built.
fn k5net() -> PathBuf {
    std::env::var_os("K5NET_TEST_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_k5net")))
}

/// Whom the helper runs as here: as root (the root run, under sudo), the sudo user's uid
/// and gid, as the program runs it; else `None`, this process's own user.
fn as_user() -> Option<(u32, u32)> {
    if k5net_io::process::euid() != 0 {
        return None;
    }
    let id = |n: &str| -> u32 {
        let v = std::env::var(n).unwrap_or_else(|_| panic!("root with no {n}: run it by sudo"));
        v.parse().unwrap_or_else(|e| panic!("{n} {v:?}: {e}"))
    };
    Some((id("SUDO_UID"), id("SUDO_GID")))
}

/// The helper, run as [`as_user`] says.
fn helper_child() -> Child {
    let args = vec![HELPER_COMMAND.into()];
    match as_user() {
        None => Child::same_user(k5net(), args),
        Some((uid, gid)) => Child::new(k5net(), args, uid, gid),
    }
}

/// The helper as a runner, run as [`as_user`] says.
fn same_user() -> Runner {
    Runner::Child(helper_child())
}

/// The real program answers `whoami` with the uid it runs as (this process's, or as
/// root the sudo user's), through the frame. As root, the helper started with no user
/// set refuses: it never runs as root.
#[test]
fn the_program_answers_through_the_frame() {
    let euid = k5net_io::process::euid();
    let uid = as_user().map_or(euid, |(u, _)| u);
    assert_eq!(same_user().whoami(euid), Ok(uid));
    assert_eq!(
        helper_child().call(&Request::Whoami),
        Ok(Answer::Whoami { uid })
    );
    if euid == 0 {
        let root = Child::same_user(k5net(), vec![HELPER_COMMAND.into()]);
        match root.call(&Request::Whoami) {
            Err(Error::AsUser(why)) => assert!(why.contains("never runs as root"), "{why}"),
            other => panic!("the helper as root: {other:?}"),
        }
    }
}

/// Where there is no Secure Enclave, the helper says so, typed, for every operation.
#[cfg(not(target_os = "macos"))]
#[test]
fn where_there_is_no_enclave_the_helper_says_so() {
    use k5enclave::Access;
    let run = same_user();
    assert_eq!(run.enroll(Access::TouchId), Err(Error::Unsupported));
    let p = [4u8; 65];
    assert_eq!(run.load(&[1], &p, Access::TouchId), Err(Error::Unsupported));
    assert_eq!(
        run.sign(&[1], &p, Access::TouchId, "a test", &[0; 32]),
        Err(Error::Unsupported)
    );
    assert_eq!(
        run.decrypt(&[1], &p, Access::TouchId, "a test", &[0; 8]),
        Err(Error::Unsupported)
    );
}

/// What is no request (bytes that are no frame, or an answer's frame) is refused with
/// an error answer and exit 2.
#[test]
fn the_helper_refuses_what_is_no_request() {
    for input in [b"not a frame".to_vec(), Answer::Loaded.encode().unwrap()] {
        let mut cmd = Command::new(k5net());
        if let Some((uid, gid)) = as_user() {
            cmd.uid(uid).gid(gid);
        }
        let mut child = cmd
            .arg(HELPER_COMMAND)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("k5net starts");
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{input:?}");
        let frame = read_frame(&mut &out.stdout[..]).expect("an answer's frame");
        match Answer::decode(&frame) {
            Ok(Answer::Failed(Error::Child(why))) => {
                assert!(why.contains("read no request"), "{why}")
            }
            other => panic!("{other:?}"),
        }
    }
}

#[cfg(all(target_os = "macos", feature = "dev-approver-test"))]
mod enclave {
    use super::*;
    use k5control::sig::token_verify;
    use k5enclave::Access;
    use k5enclave::der::{P256_HALF_ORDER, key_record};
    use k5net_daemon::tools::approver;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// Not root: the helper as this user. Root (sudo): what the program itself would
    /// use, `enclave_runner`, which must be a child of the sudo user (not 0) that says
    /// it runs as that uid.
    fn runner() -> Runner {
        let euid = k5net_io::process::euid();
        if euid != 0 {
            return same_user();
        }
        approver::set_helper_exe(k5net());
        let run = approver::enclave_runner().unwrap_or_else(|f| panic!("as root: {}", f.msg));
        let Runner::Child(child) = &run else {
            panic!("as root the Enclave work runs in this process: {run:?}");
        };
        let (uid, gid) = child.user().expect("a child of the sudo user");
        assert_ne!(uid, 0, "the helper as root");
        assert_ne!(gid, 0, "the helper in group 0");
        assert_eq!(
            run.whoami(euid),
            Ok(uid),
            "the helper runs as the sudo user"
        );
        run
    }

    /// Make, restore and judge, sign (verified under the key's record, `s` in the lower
    /// half), and open what was sealed to it: all through the helper.
    #[test]
    fn make_load_sign_and_decrypt_through_the_helper() {
        let run = runner();
        let access = Access::TestPrivateKeyUse;
        let k = k5enclave::enroll(&run, access).expect("a key, through the helper");
        assert_eq!(k.public[0], 4);
        k5enclave::load(&run, &k.blob, &k.public, access).expect("it loads back as itself");
        let record = key_record(&k.public).expect("a record");
        for n in 0..8u8 {
            let digest = [n; 32];
            let sig = k5enclave::sign(&run, &k.blob, &k.public, access, "a test", &digest)
                .expect("it signs");
            assert!(sig[32..] <= P256_HALF_ORDER[..], "s in the upper half");
            token_verify(&record, &digest, &sig).expect("the signature verifies");
        }
        let seed: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(29)).collect();
        // Encrypting to the public half needs no Enclave: here, in this process.
        let sealed = k5enclave::encrypt(&k.public, &seed).expect("it encrypts");
        let open = k5enclave::decrypt(&run, &k.blob, &k.public, access, "a test", &sealed)
            .expect("it opens with its key, through the helper");
        assert_eq!(open, seed);
    }

    /// The Enclave's own errors come back as themselves: a Touch ID key where there is no
    /// Touch ID (-25293), another key's blob (NotThisKey), a key that needs the user
    /// with nobody to ask (LocalAuthentication -1004), and an access byte the build does
    /// not know.
    #[test]
    fn the_enclaves_errors_come_back_typed() {
        let run = runner();
        match k5enclave::enroll(&run, Access::TouchId) {
            Err(Error::Create { code, .. }) => assert_eq!(code, -25293),
            other => panic!("a Touch ID key with no Touch ID: {other:?}"),
        }
        let a = k5enclave::enroll(&run, Access::TestPrivateKeyUse).expect("a");
        let b = k5enclave::enroll(&run, Access::TestPrivateKeyUse).expect("b");
        assert_eq!(
            k5enclave::load(&run, &b.blob, &a.public, Access::TestPrivateKeyUse),
            Err(Error::NotThisKey)
        );
        let u = k5enclave::enroll(&run, Access::TestUserPresence).expect("a user-presence key");
        match k5enclave::sign(
            &run,
            &u.blob,
            &u.public,
            Access::TestUserPresence,
            "nobody here",
            &[3; 32],
        ) {
            Err(Error::Refused {
                touch_id: true,
                code,
                ..
            }) => assert_eq!(code, -1004),
            other => panic!("not LocalAuthentication's refusal: {other:?}"),
        }
        if let Runner::Child(c) = &run {
            assert_eq!(
                c.call(&Request::Make { access: 9 }),
                Err(Error::UnknownAccess(9))
            );
        }
    }

    /// The approver's own commands, as they run: enroll writes root's files (0600, in a
    /// 0700 directory of this process's user) and the key opens and signs. As root, the
    /// Enclave work went through the helper as the sudo user (`runner` checks it), and the
    /// files are root's; as the node's user, the program runs it here and they are its.
    #[test]
    fn the_approvers_files_stay_this_processs_and_its_key_signs() {
        let euid = k5net_io::process::euid();
        let run = runner();
        let mut n = [0u8; 4];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut n))
            .unwrap();
        let d = std::env::temp_dir().join(format!(
            "k5enclave-as-user-{:02x}{:02x}{:02x}{:02x}",
            n[0], n[1], n[2], n[3]
        ));
        let dir = d.join("approver");
        std::fs::create_dir_all(&d).unwrap();
        let p = k5p_crypto::RustCrypto;
        approver::enroll(
            &p,
            &dir,
            "alice",
            false,
            Access::TestPrivateKeyUse,
            &mut Vec::new(),
        )
        .expect("enroll, as the program runs it");
        for f in ["alice.key", "alice.record"] {
            let m = std::fs::metadata(dir.join(f)).unwrap();
            assert_eq!(m.uid(), euid, "{f} is this process's user's");
            assert_eq!(m.permissions().mode() & 0o777, 0o600, "{f}");
        }
        assert_eq!(std::fs::metadata(&dir).unwrap().uid(), euid);
        let key = approver::EnclaveKey::open(&p, &dir, "alice").expect("it opens");
        let digest = [0x42u8; 32];
        let record = approver::ApprovalKey::record(&key);
        let file =
            approver::KeyFile::decode(&p, &std::fs::read(dir.join("alice.key")).unwrap()).unwrap();
        let sig = k5enclave::sign(
            &run,
            &file.blob,
            &file.public,
            Access::TestPrivateKeyUse,
            "a test",
            &digest,
        )
        .expect("it signs");
        token_verify(&record, &digest, &sig).expect("under the file's record");
        let _ = std::fs::remove_dir_all(&d);
    }
}
