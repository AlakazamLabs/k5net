//! The log's rotation, with the program itself (`k5net run`, the signer's `tunnel off`,
//! static peers, so no root): its configuration names a `log-file`; every line goes
//! there (none to the standard error it was started with); its pid file is beside the
//! control socket. The file is rotated as the package's rotation does it: on macOS by
//! newsyslog, with the shipped entry (`k5net.newsyslog.conf`) at this test's paths and
//! owned by this test's user, forced (`-F`), not as root (`-r`); on Linux by moving it
//! aside and sending `SIGHUP`, as newsyslog would (the Linux unit logs to the journal,
//! `docs/logging.md`). The daemon must then write to a new file at the same path
//! (`log-reopened` first), keep running, and stop on `SIGTERM` with its pid file
//! removed.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use k5net_daemon::hex;

fn scratch() -> PathBuf {
    let mut n = [0u8; 6];
    k5net_daemon::random::os_random(&mut n).unwrap();
    let d = std::env::temp_dir().join(format!("k5r-{}", hex::encode(&n)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(
            t0.elapsed() < Duration::from_secs(secs),
            "{what}: not within {secs} s"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn text(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn signal(pid: u32, sig: &str) {
    let st = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .unwrap();
    assert!(st.success(), "kill {sig} {pid}");
}

#[test]
fn the_log_file_is_rotated_and_opened_again() {
    let d = scratch();
    std::fs::create_dir_all(d.join("log")).unwrap();
    std::fs::write(d.join("peers"), "").unwrap();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let log = d.join("log").join("k5net.log");
    let socket = d.join("run").join("k5net.sock");
    let pid_file = d.join("run").join("k5net.pid");
    let conf = d.join("k5net.conf");
    std::fs::write(
        &conf,
        format!(
            "network-id {id}\naddress 198.18.0.1\naddress 2001:2:0:5::1\nmesh 198.18.0.0/16\n\
             mesh 2001:2:0:5::/64\nlisten 127.0.0.1:{port}\nrole signer\ntunnel off\nstate-dir {state}\n\
             socket {sock}\nuser-socket off\nlog debug\ndev-static-peers {peers}\n\
             log-file {log}\n",
            id = "07".repeat(32),
            state = d.join("state").display(),
            sock = socket.display(),
            peers = d.join("peers").display(),
            log = log.display(),
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_k5net"))
        .args(["run", "--config"])
        .arg(&conf)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let t0 = Instant::now();
    while text(&pid_file).trim() != pid.to_string() {
        if let Some(st) = child.try_wait().unwrap() {
            let mut err = String::new();
            use std::io::Read;
            let _ = child.stderr.take().unwrap().read_to_string(&mut err);
            panic!(
                "the daemon ended ({st:?}) before its pid file\nlog: {}\nstderr: {err}",
                text(&log)
            );
        }
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "no pid file in 20 s\nlog: {}",
            text(&log)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let first = text(&log);
    assert!(first.contains("event=control-socket"), "{first}");
    assert!(!first.contains("event=log-reopened"), "{first}");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&log).unwrap().permissions().mode() & 0o777,
        0o640
    );

    // The rotation.
    let rotated: PathBuf;
    if cfg!(target_os = "macos") {
        use std::os::unix::fs::MetadataExt;
        let me = std::fs::metadata(&d).unwrap();
        let owner = format!("{}:{}", me.uid(), me.gid());
        let shipped =
            text(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src/units/k5net.newsyslog.conf"));
        let entry = shipped
            .replace("/var/log/k5net/k5net.log", &log.display().to_string())
            .replace("/var/run/k5net/k5net.pid", &pid_file.display().to_string())
            // Its owner is the daemon's user, who is not there on a test machine: this
            // test's own user instead (newsyslog sets an owner even with none named).
            .replace("_k5net:_k5net", &owner);
        assert_eq!(entry.matches(&*log.display().to_string()).count(), 1);
        let nconf = d.join("newsyslog.conf");
        std::fs::write(&nconf, entry).unwrap();
        let out = Command::new("/usr/sbin/newsyslog")
            .args(["-r", "-F", "-f"])
            .arg(&nconf)
            .output()
            .expect("newsyslog, macOS's own");
        assert!(
            out.status.success(),
            "newsyslog: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // Compressed (the J flag) once the daemon was signalled.
        rotated = d.join("log").join("k5net.log.0.bz2");
        wait_for("k5net.log.0.bz2", 20, || rotated.exists());
    } else {
        rotated = d.join("log").join("k5net.log.0");
        std::fs::rename(&log, &rotated).unwrap();
        signal(pid, "-HUP");
    }
    wait_for("the new file with log-reopened", 20, || {
        text(&log).contains("event=log-reopened")
    });
    let new = text(&log);
    assert!(
        new.lines()
            .next()
            .is_some_and(|l| l.contains("event=log-reopened")),
        "the new file starts with log-reopened: {new}"
    );
    if !cfg!(target_os = "macos") {
        let old = text(&rotated);
        assert!(
            old.starts_with(&first),
            "the old lines stayed in the old file"
        );
        assert!(!old.contains("event=log-reopened"), "{old}");
    }
    assert!(
        child.try_wait().unwrap().is_none(),
        "SIGHUP stopped the daemon"
    );

    // A second rotation the same way works too: the file is opened again each time.
    if !cfg!(target_os = "macos") {
        std::fs::rename(&log, d.join("log").join("k5net.log.1")).unwrap();
        signal(pid, "-HUP");
        wait_for("the third file", 20, || {
            text(&log).contains("event=log-reopened")
        });
    }

    // SIGTERM: it stops, says so in the new file, and removes its pid file.
    signal(pid, "-TERM");
    let t0 = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "it did not stop");
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut err = String::new();
    let mut out = String::new();
    use std::io::Read;
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let last = text(&log);
    assert!(status.success(), "{status:?}\n{last}\nstderr: {err}");
    assert!(last.contains("event=stopped"), "{last}");
    assert!(!pid_file.exists(), "the pid file is removed");
    assert!(
        err.is_empty() && out.is_empty(),
        "every line goes to the log file: stderr {err:?} stdout {out:?}"
    );
    eprintln!(
        "log rotation: {} lines before, rotated to {}, then {} lines in the new file",
        first.lines().count(),
        rotated.display(),
        last.lines().count()
    );
    let _ = std::fs::remove_dir_all(&d);
}
