//! The Enclave operation as the invoking user, never as root.
//!
//! A key bound to the enrolled fingers (`biometryCurrentSet`) needs the biometric set of
//! the user whose process makes or uses it, and root has none: as uid 0 the Enclave
//! refuses to make such a key (`NSOSStatusErrorDomain -25293`, under it
//! `com.apple.LocalAuthentication -1000`, "Failed to get bio catacomb UUID for user 0").
//! The approver's commands run as root (`sudo k5net approver …`) for their files: the
//! approver directory, the configuration, the state. So, when the program runs as root,
//! **the Enclave operation alone** runs in a child process as the user who ran sudo:
//!
//! - **Who** ([`run_as`]): not root, the operation runs in this process ([`RunAs::Here`]).
//!   As root, the user is `SUDO_UID` and `SUDO_GID`, and must be the user at the Mac's
//!   screen (the console user). Refused, loudly, if either is missing or not a number,
//!   if either is 0, or if nobody, or someone else, is at the screen.
//! - **How** ([`Child`]): the program runs itself again (its caller names the program
//!   and the hidden command) with `Command::uid` and `gid` set, its environment emptied,
//!   in `/`. The standard library starts it by fork and exec when a uid is set: between
//!   the two the child runs only `setgroups` (the supplementary groups emptied),
//!   `setgid`, `setuid` and `execve`, and no Security call is made before the new
//!   program starts. The parent never forks itself to call Security.
//! - **What** ([`crate::frame`]): one request on the child's standard input (the
//!   operation, the blob, the public key it must restore to, the access's byte, and the
//!   prompt's text or the digest), one answer on its standard output (the public key and
//!   blob, the signature, the plaintext, or the error, typed as the in-process call gives
//!   it).
//! - **The child** ([`serve`]) reads one request, does it with the in-process call
//!   ([`crate::here`]), writes the answer and exits. It refuses to run as root. It opens
//!   no file: the approver directory is root's and 0700, and the child neither can nor
//!   needs to read it. The prompt's text is the parent's, shown unchanged; each
//!   signature and each decrypt is its own child, with its own fresh `LAContext`.
//! - **What stays in the parent:** every file (read, judged and written as root, exactly
//!   as before), the digest and the prompt, the check of every signature under the key
//!   file's record, and `encrypt` (to a public key: no Enclave).
//!
//! The child is a process of the user's. For the moment it runs, a process of that same
//! user could read the blob from it, and a blob lets a process of the user's ask the
//! Enclave for a signature, after one touch: the gate is the touch and the prompt read
//! with it (README.md, "The prompt, and who shows it"), as it is for any process of the
//! key file's user.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::frame::{Answer, Request, read_frame, wipe};
use crate::{Access, Enrolled, Error};

/// Where an Enclave operation runs: [`run_as`]'s answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunAs {
    /// In this process (it is not root).
    Here,
    /// In a child of this user and group (this process is root, run by sudo).
    User {
        /// `SUDO_UID`.
        uid: u32,
        /// `SUDO_GID`.
        gid: u32,
    },
}

/// Who runs the Enclave operation, from this process's effective uid, `SUDO_UID` and
/// `SUDO_GID` as given, and the user at the screen (`None` if nobody is). Not root:
/// here. Root: the sudo user, who must be the one at the screen; anything else is
/// refused ([`Error::AsUser`], saying why and what to do).
pub fn run_as(
    euid: u32,
    sudo_uid: Option<&str>,
    sudo_gid: Option<&str>,
    console: Option<u32>,
) -> Result<RunAs, Error> {
    if euid != 0 {
        return Ok(RunAs::Here);
    }
    let uid = id("SUDO_UID", sudo_uid)?;
    let gid = id("SUDO_GID", sudo_gid)?;
    if uid == 0 {
        return Err(Error::AsUser(
            "SUDO_UID is 0: root has no enrolled fingers. Run `sudo k5net …` from your own \
             account, the one logged in at this Mac's screen"
                .into(),
        ));
    }
    if gid == 0 {
        return Err(Error::AsUser(
            "SUDO_GID is 0: the Enclave helper never runs in group 0. Run `sudo k5net …` from \
             your own account, the one logged in at this Mac's screen"
                .into(),
        ));
    }
    match console {
        None | Some(0) => Err(Error::AsUser(format!(
            "nobody is logged in at this Mac's screen: Touch ID asks the user at the screen \
             (SUDO_UID {uid}). Log in at the Mac and run it from that account"
        ))),
        Some(c) if c != uid => Err(Error::AsUser(format!(
            "SUDO_UID {uid} is not the user logged in at this Mac's screen (uid {c}): run \
             `sudo k5net …` from the account at the screen"
        ))),
        Some(_) => Ok(RunAs::User { uid, gid }),
    }
}

/// A user or group id as sudo writes it: 1 to 10 decimal digits, nothing else.
fn id(name: &str, text: Option<&str>) -> Result<u32, Error> {
    let Some(t) = text else {
        return Err(Error::AsUser(format!(
            "this runs as root with no {name}: the Enclave operation runs as the user who ran \
             sudo (root has no enrolled fingers), and there is none. Run it as `sudo k5net …` \
             from the account logged in at this Mac's screen"
        )));
    };
    if t.is_empty() || t.len() > 10 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::AsUser(format!("{name} {t:?} is not a number")));
    }
    t.parse::<u32>()
        .map_err(|_| Error::AsUser(format!("{name} {t:?} is not a user or group id")))
}

/// The program that serves one Enclave operation, and as whom it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Child {
    exe: PathBuf,
    args: Vec<String>,
    user: Option<(u32, u32)>,
}

impl Child {
    /// `exe` with `args` (the hidden command that calls [`serve`]), run as `uid` and
    /// `gid`.
    pub fn new(exe: PathBuf, args: Vec<String>, uid: u32, gid: u32) -> Child {
        Child {
            exe,
            args,
            user: Some((uid, gid)),
        }
    }

    /// `exe` with `args`, run as this process's own user (no uid or gid set): the tests'
    /// way to run the helper where nobody can change user.
    pub fn same_user(exe: PathBuf, args: Vec<String>) -> Child {
        Child {
            exe,
            args,
            user: None,
        }
    }

    /// The user and group it runs as, if set.
    pub fn user(&self) -> Option<(u32, u32)> {
        self.user
    }

    /// Runs the helper once: `request` on its input, its answer read back. An answer
    /// that is an error is that error; a helper that did not start, said nothing that
    /// reads as an answer, or failed with no error said is [`Error::Child`].
    pub fn call(&self, request: &Request) -> Result<Answer, Error> {
        let frame = request
            .encode()
            .map_err(|r| Error::Child(format!("the request could not be framed: {r}")))?;
        let mut cmd = Command::new(&self.exe);
        cmd.args(&self.args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some((uid, gid)) = self.user {
            cmd.uid(uid).gid(gid);
        }
        let mut child = cmd.spawn().map_err(|e| {
            Error::Child(format!(
                "the Enclave helper {} did not start: {e}",
                self.exe.display()
            ))
        })?;
        let sent = match child.stdin.take() {
            // Dropped at the end of this arm: the helper's input ends.
            Some(mut input) => input
                .write_all(&frame)
                .and_then(|()| input.flush())
                .map_err(|e| e.to_string()),
            None => Err("no pipe to its input".into()),
        };
        let read = match child.stdout.take() {
            Some(mut output) => read_frame(&mut output),
            None => Err("no pipe from its output".into()),
        };
        let status = child
            .wait()
            .map_err(|e| Error::Child(format!("the Enclave helper: {e}")))?;
        let mut body = match (sent, read) {
            (_, Ok(f)) => f,
            (Ok(()), Err(r)) => {
                return Err(Error::Child(format!(
                    "the Enclave helper ({status}) answered nothing: {r}"
                )));
            }
            (Err(s), Err(r)) => {
                return Err(Error::Child(format!(
                    "the Enclave helper ({status}) took no request ({s}) and answered nothing \
                     ({r})"
                )));
            }
        };
        let answer = Answer::decode(&body);
        wipe(&mut body);
        match answer {
            Ok(Answer::Failed(e)) => Err(e),
            Ok(a) if status.success() => Ok(a),
            Ok(a) => Err(Error::Child(format!(
                "the Enclave helper ({status}) answered {a:?}"
            ))),
            Err(r) => Err(Error::Child(format!(
                "the Enclave helper's answer ({status}): {r}"
            ))),
        }
    }
}

/// Where the Enclave operations run: in this process, or in a [`Child`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Runner {
    /// In this process.
    Here,
    /// In the child.
    Child(Child),
}

/// An answer of the wrong kind for `op`: its error if it is one.
fn unexpected(op: &str, a: Answer) -> Error {
    match a {
        Answer::Failed(e) => e,
        other => Error::Child(format!("the Enclave helper answered {other:?} to {op}")),
    }
}

impl Runner {
    /// [`crate::here::enroll`], where this runner says.
    pub fn enroll(&self, access: Access) -> Result<Enrolled, Error> {
        match self {
            Runner::Here => crate::here::enroll(access),
            Runner::Child(c) => match c.call(&Request::Make {
                access: access.byte(),
            })? {
                Answer::Made { public, blob } => Ok(Enrolled { blob, public }),
                other => Err(unexpected("make", other)),
            },
        }
    }

    /// [`crate::here::load`], where this runner says.
    pub fn load(&self, blob: &[u8], expected: &[u8; 65], access: Access) -> Result<(), Error> {
        match self {
            Runner::Here => crate::here::load(blob, expected, access),
            Runner::Child(c) => match c.call(&Request::Load {
                access: access.byte(),
                expected: *expected,
                blob: blob.to_vec(),
            })? {
                Answer::Loaded => Ok(()),
                other => Err(unexpected("load", other)),
            },
        }
    }

    /// [`crate::here::sign`], where this runner says.
    pub fn sign(
        &self,
        blob: &[u8],
        expected: &[u8; 65],
        access: Access,
        reason: &str,
        digest: &[u8; 32],
    ) -> Result<[u8; 64], Error> {
        match self {
            Runner::Here => crate::here::sign(blob, expected, access, reason, digest),
            Runner::Child(c) => match c.call(&Request::Sign {
                access: access.byte(),
                expected: *expected,
                digest: *digest,
                blob: blob.to_vec(),
                reason: reason.to_string(),
            })? {
                Answer::Signed(sig) => Ok(sig),
                other => Err(unexpected("sign", other)),
            },
        }
    }

    /// [`crate::here::decrypt`], where this runner says.
    pub fn decrypt(
        &self,
        blob: &[u8],
        expected: &[u8; 65],
        access: Access,
        reason: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        match self {
            Runner::Here => crate::here::decrypt(blob, expected, access, reason, ciphertext),
            Runner::Child(c) => match c.call(&Request::Decrypt {
                access: access.byte(),
                expected: *expected,
                blob: blob.to_vec(),
                reason: reason.to_string(),
                ciphertext: ciphertext.to_vec(),
            })? {
                Answer::Decrypted(plain) => Ok(plain),
                other => Err(unexpected("decrypt", other)),
            },
        }
    }

    /// The effective uid the operations run as: this process's (`euid`, given by the
    /// caller) here, or the child's own answer.
    pub fn whoami(&self, euid: u32) -> Result<u32, Error> {
        match self {
            Runner::Here => Ok(euid),
            Runner::Child(c) => match c.call(&Request::Whoami)? {
                Answer::Whoami { uid } => Ok(uid),
                other => Err(unexpected("whoami", other)),
            },
        }
    }
}

/// The child's side (the hidden command): reads one request from `input`, does it with
/// the in-process call, writes the answer to `output`. `euid` is this process's
/// effective uid: 0 is refused, the helper never runs as root. The exit status: 0 when
/// a request was read and answered (its answer may be an error), 2 when none was read,
/// the helper is root, or the answer could not be written.
pub fn serve(input: &mut dyn Read, output: &mut dyn Write, euid: u32) -> i32 {
    let (mut answer, code) = if euid == 0 {
        (
            Answer::Failed(Error::AsUser(
                "the Enclave helper never runs as root (root has no enrolled fingers)".into(),
            )),
            2,
        )
    } else {
        match read_frame(input).and_then(|f| Request::decode(&f).map_err(|r| r.to_string())) {
            Ok(request) => (answer_to(request, euid), 0),
            Err(why) => (
                Answer::Failed(Error::Child(format!("the helper read no request: {why}"))),
                2,
            ),
        }
    };
    let framed = answer.encode().or_else(|r| {
        Answer::Failed(Error::Child(format!("the answer could not be framed: {r}"))).encode()
    });
    if let Answer::Decrypted(plain) = &mut answer {
        wipe(plain);
    }
    let Ok(mut frame) = framed else {
        return 2;
    };
    let wrote = output.write_all(&frame).and_then(|()| output.flush());
    wipe(&mut frame);
    match wrote {
        Ok(()) => code,
        Err(_) => 2,
    }
}

/// One request, done here.
fn answer_to(request: Request, euid: u32) -> Answer {
    fn access(b: u8) -> Result<Access, Error> {
        Access::from_byte(b).ok_or(Error::UnknownAccess(b))
    }
    let done = match request {
        Request::Make { access: a } => {
            access(a)
                .and_then(crate::here::enroll)
                .map(|e| Answer::Made {
                    public: e.public,
                    blob: e.blob,
                })
        }
        Request::Load {
            access: a,
            expected,
            blob,
        } => access(a)
            .and_then(|a| crate::here::load(&blob, &expected, a))
            .map(|()| Answer::Loaded),
        Request::Sign {
            access: a,
            expected,
            digest,
            blob,
            reason,
        } => access(a)
            .and_then(|a| crate::here::sign(&blob, &expected, a, &reason, &digest))
            .map(Answer::Signed),
        Request::Decrypt {
            access: a,
            expected,
            blob,
            reason,
            ciphertext,
        } => access(a)
            .and_then(|a| crate::here::decrypt(&blob, &expected, a, &reason, &ciphertext))
            .map(Answer::Decrypted),
        Request::Whoami => Ok(Answer::Whoami { uid: euid }),
    };
    done.unwrap_or_else(Answer::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(r: Result<RunAs, Error>) -> String {
        match r {
            Err(Error::AsUser(why)) => why,
            other => panic!("not refused: {other:?}"),
        }
    }

    /// Not root: here, whatever the environment says.
    #[test]
    fn not_root_runs_here() {
        assert_eq!(run_as(501, None, None, None), Ok(RunAs::Here));
        assert_eq!(
            run_as(501, Some("0"), Some("0"), Some(502)),
            Ok(RunAs::Here)
        );
        assert_eq!(run_as(1, Some("junk"), None, None), Ok(RunAs::Here));
    }

    /// Root, run by the user at the screen: that user and group.
    #[test]
    fn root_with_sudo_uid_runs_as_that_user() {
        assert_eq!(
            run_as(0, Some("501"), Some("20"), Some(501)),
            Ok(RunAs::User { uid: 501, gid: 20 })
        );
        assert_eq!(
            run_as(0, Some("4294967295"), Some("1"), Some(u32::MAX)),
            Ok(RunAs::User {
                uid: u32::MAX,
                gid: 1
            })
        );
    }

    /// Root with no sudo user: refused, saying to run sudo from the account at the
    /// screen.
    #[test]
    fn root_without_sudo_uid_is_refused() {
        let why = refused(run_as(0, None, Some("20"), Some(501)));
        assert!(why.contains("no SUDO_UID"), "{why}");
        assert!(why.contains("root has no enrolled fingers"), "{why}");
        let why = refused(run_as(0, Some("501"), None, Some(501)));
        assert!(why.contains("no SUDO_GID"), "{why}");
    }

    /// SUDO_UID 0 (sudo run by root itself) and SUDO_GID 0: refused.
    #[test]
    fn sudo_uid_zero_is_refused() {
        let why = refused(run_as(0, Some("0"), Some("20"), Some(501)));
        assert!(why.contains("SUDO_UID is 0"), "{why}");
        let why = refused(run_as(0, Some("501"), Some("0"), Some(501)));
        assert!(why.contains("SUDO_GID is 0"), "{why}");
    }

    /// Ids that are not plain decimal numbers: refused, never read leniently.
    #[test]
    fn an_id_that_is_not_a_number_is_refused() {
        for bad in [
            "",
            "+501",
            "-1",
            " 501",
            "501 ",
            "5o1",
            "0x1f5",
            "4294967296",
        ] {
            let why = refused(run_as(0, Some(bad), Some("20"), Some(501)));
            assert!(why.starts_with("SUDO_UID"), "{bad:?}: {why}");
            let why = refused(run_as(0, Some("501"), Some(bad), Some(501)));
            assert!(why.starts_with("SUDO_GID"), "{bad:?}: {why}");
        }
    }

    /// The sudo user must be the user at the screen: nobody there (or root's login
    /// window), or another user, is refused.
    #[test]
    fn the_sudo_user_must_be_at_the_screen() {
        let why = refused(run_as(0, Some("501"), Some("20"), None));
        assert!(why.contains("nobody is logged in"), "{why}");
        let why = refused(run_as(0, Some("501"), Some("20"), Some(0)));
        assert!(why.contains("nobody is logged in"), "{why}");
        let why = refused(run_as(0, Some("501"), Some("20"), Some(502)));
        assert!(why.contains("SUDO_UID 501 is not the user"), "{why}");
    }

    fn served(input: &[u8], euid: u32) -> (i32, Answer) {
        let mut out = Vec::new();
        let code = serve(&mut &input[..], &mut out, euid);
        let frame = read_frame(&mut &out[..]).expect("one frame");
        assert_eq!(frame.len(), out.len(), "nothing after the frame");
        (code, Answer::decode(&frame).expect("an answer"))
    }

    /// The helper answers whoami with the uid it is given, exit 0.
    #[test]
    fn serve_answers_whoami() {
        let (code, a) = served(&Request::Whoami.encode().unwrap(), 501);
        assert_eq!((code, a), (0, Answer::Whoami { uid: 501 }));
    }

    /// As root the helper does nothing: refused, exit 2, before it reads the request.
    #[test]
    fn serve_refuses_to_run_as_root() {
        let (code, a) = served(&Request::Whoami.encode().unwrap(), 0);
        assert_eq!(code, 2);
        match a {
            Answer::Failed(Error::AsUser(why)) => assert!(why.contains("never runs as root")),
            other => panic!("{other:?}"),
        }
    }

    /// No request (nothing, a cut frame, a frame that is not a request): an error
    /// answer, exit 2.
    #[test]
    fn serve_refuses_what_is_no_request() {
        let mut cut = Request::Whoami.encode().unwrap();
        cut.pop();
        for input in [
            Vec::new(),
            cut,
            Answer::Loaded.encode().unwrap(),
            vec![0, 0, 0, 3, 1, 1],
        ] {
            let (code, a) = served(&input, 501);
            assert_eq!(code, 2, "{input:?}");
            match a {
                Answer::Failed(Error::Child(why)) => {
                    assert!(why.contains("read no request"), "{why}")
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// An access byte the build does not know: that error, typed, exit 0 (a request was
    /// read and answered).
    #[test]
    fn serve_refuses_an_unknown_access() {
        let (code, a) = served(&Request::Make { access: 9 }.encode().unwrap(), 501);
        assert_eq!((code, a), (0, Answer::Failed(Error::UnknownAccess(9))));
    }

    /// Where there is no Secure Enclave, the helper says so, typed.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn serve_says_unsupported_where_there_is_no_enclave() {
        let (code, a) = served(&Request::Make { access: 0 }.encode().unwrap(), 501);
        assert_eq!((code, a), (0, Answer::Failed(Error::Unsupported)));
    }

    /// A helper that does not start: a Child error that names it.
    #[test]
    fn a_helper_that_does_not_start_is_a_child_error() {
        let c = Child::same_user(PathBuf::from("/nonexistent/k5net-helper"), vec![]);
        match c.call(&Request::Whoami) {
            Err(Error::Child(why)) => {
                assert!(why.contains("/nonexistent/k5net-helper"), "{why}");
                assert!(why.contains("did not start"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// A program that answers nothing (`true`) or something that is no frame (`echo`):
    /// a Child error, never an answer.
    #[test]
    fn a_helper_that_answers_no_frame_is_a_child_error() {
        for (exe, args) in [
            ("/usr/bin/true", vec![]),
            ("/bin/echo", vec!["hello, not a frame".to_string()]),
        ] {
            let c = Child::same_user(PathBuf::from(exe), args);
            match c.call(&Request::Whoami) {
                Err(Error::Child(why)) => assert!(why.contains("answered nothing"), "{exe}: {why}"),
                other => panic!("{exe}: {other:?}"),
            }
        }
    }
}
