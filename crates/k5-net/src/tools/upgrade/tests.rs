//! `k5net upgrade`'s commands under a scratch root, with a stand-in for the system: a
//! first install, the adopting of a v0.1 install with its units, the status, the
//! refusals (an upgrade pending, the signer's next key); keys and state untouched.

use super::*;
use k5p_crypto::Provider as _;
use std::cell::RefCell;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

/// This host is a Mac: the units, the restart and the watcher's job are launchd's.
const MAC: bool = cfg!(target_os = "macos");

/// Every unit a package ships, Linux's and the Mac's.
const UNITS: [&str; 7] = [
    "k5net.service",
    "k5net-signer.service",
    "journald@k5net.conf",
    "k5net-hosts.path",
    "k5net-hosts.service",
    "dev.k5net.daemon.plist",
    "k5net.newsyslog.conf",
];

/// The unit a member's first install writes on this host, its package file, and the
/// second file it leaves (on a Mac the property list, staged beside the program and
/// reached through `current`, never in /Library/LaunchDaemons).
fn host_units() -> (&'static str, &'static str, &'static str, &'static str) {
    if MAC {
        (
            "etc/newsyslog.d/k5net.conf",
            "k5net.newsyslog.conf",
            "usr/local/lib/k5net/current/dev.k5net.daemon.plist",
            "dev.k5net.daemon.plist",
        )
    } else {
        (
            "etc/systemd/system/k5net.service",
            "k5net.service",
            "etc/systemd/journald@k5net.conf",
            "journald@k5net.conf",
        )
    }
}

/// The call that restarts a member's service on this host.
fn restart_call() -> &'static str {
    if MAC {
        "launchctl kickstart -k system/dev.k5net.daemon"
    } else {
        "systemctl restart k5net.service"
    }
}

/// Whether a call starts the daemon, or has it started at the next boot: launchd given or
/// told to run anything, or systemd told to do anything with k5net's service. The program
/// called decides, not a file's name: on a Mac the package's files, k5net.service among
/// them, are each named to `xattr`.
fn starts_the_daemon(call: &str) -> bool {
    let mut words = call.split(' ');
    match words.next() {
        Some("launchctl") => words.next().is_some_and(|verb| {
            [
                "bootstrap",
                "load",
                "kickstart",
                "start",
                "enable",
                "submit",
            ]
            .contains(&verb)
        }),
        Some("systemctl") => words.any(|w| w == "k5net.service" || w == "k5net"),
        _ => false,
    }
}

/// The system, standing in: each call recorded; `k5net version` answers 0.1.0.
#[derive(Default)]
struct Standin {
    calls: RefCell<Vec<String>>,
}

impl System for Standin {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        self.calls
            .borrow_mut()
            .push(format!("{program} {}", args.join(" ")));
        if args == ["version"] {
            return Ok("k5net 0.1.0\n".into());
        }
        Ok(String::new())
    }
}

fn root(name: &str) -> Layout {
    let mut n = [0u8; 4];
    crate::random::os_random(&mut n).unwrap();
    let r = std::env::temp_dir().join(format!("k5upcmd-{name}-{}", crate::hex::encode(&n)));
    for d in ["usr/local/bin", "etc/systemd/system", "var/lib/k5net/keys"] {
        fs::create_dir_all(r.join(d)).unwrap();
    }
    for d in ["", "usr", "usr/local", "usr/local/bin"] {
        fs::set_permissions(r.join(d), fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(r.join("var/lib/k5net/state"), b"the roster").unwrap();
    fs::write(r.join("var/lib/k5net/keys/device-key"), b"a key").unwrap();
    let owner = fs::metadata(&r).unwrap().uid();
    Layout { root: r, owner }
}

fn hashes(l: &Layout) -> Vec<Vec<u8>> {
    ["var/lib/k5net/state", "var/lib/k5net/keys/device-key"]
        .iter()
        .map(|f| fs::read(l.root.join(f)).unwrap())
        .collect()
}

fn run(l: &Layout, sys: &Standin, args: &[&str]) -> Result<String, String> {
    run_with(l, sys, args)
}

fn package(l: &Layout, commit: &str) -> PathBuf {
    let work = l.root.join(format!("work-{commit}"));
    let pkg = work.join("k5net-pkg");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(pkg.join("k5net"), format!("program {commit}")).unwrap();
    fs::set_permissions(pkg.join("k5net"), fs::Permissions::from_mode(0o755)).unwrap();
    for unit in UNITS {
        fs::write(pkg.join(unit), format!("[{unit}]")).unwrap();
    }
    let p = k5p_crypto::RustCrypto;
    let key = k5control::sig::HybridSecret::from_seed(&p, &release::TEST_SEED).unwrap();
    release::sign_dir(&p, &pkg, &key, commit, true).unwrap();
    let tar = l.root.join(format!("{commit}.tar.gz"));
    assert!(
        std::process::Command::new("tar")
            .arg("-czf")
            .arg(&tar)
            .arg("-C")
            .arg(&work)
            .arg(".")
            .status()
            .unwrap()
            .success()
    );
    tar
}

/// What the first install's test takes for a start of the daemon, and what it doesn't.
#[test]
fn a_start_of_the_daemon_is_told_from_a_file_named_for_it() {
    for call in [
        "launchctl bootstrap system /Library/LaunchDaemons/dev.k5net.daemon.plist",
        "launchctl load -w /Library/LaunchDaemons/dev.k5net.daemon.plist",
        "launchctl kickstart -k system/dev.k5net.daemon",
        "launchctl enable system/dev.k5net.daemon",
        "systemctl enable --now k5net.service",
        "systemctl start k5net.service",
        "systemctl restart k5net",
    ] {
        assert!(starts_the_daemon(call), "{call}");
    }
    for call in [
        "xattr -d com.apple.quarantine /x/k5net-pkg/k5net.service",
        "codesign --verify --strict /x/k5net-pkg/k5net",
        "spctl --assess --type execute /x/k5net-pkg/k5net",
        "systemctl daemon-reload",
        "systemctl enable --now k5net-hosts.path",
    ] {
        assert!(!starts_the_daemon(call), "{call}");
    }
}

/// A first install lays the versions out and refuses a second; the status names it.
#[test]
fn a_first_install_lays_out_versions_once() {
    let l = root("install");
    let sys = Standin::default();
    let before = hashes(&l);
    let tar = package(&l, "abcd0001");
    let tar_s = tar.display().to_string();
    let why = run(&l, &sys, &["--install", &tar_s]).unwrap_err();
    assert!(why.contains("says so (--test-network)"), "{why}");
    // A unit there already: a first install never writes over it.
    let (unit_at, unit_file, second_at, second_file) = host_units();
    let unit = l.root.join(unit_at);
    fs::create_dir_all(unit.parent().unwrap()).unwrap();
    fs::write(&unit, b"someone's").unwrap();
    let why = run(&l, &sys, &["--install", &tar_s, "--test-network"]).unwrap_err();
    assert!(why.contains("never writes over a unit"), "{why}");
    fs::remove_file(&unit).unwrap();
    // A Mac whose property list is where launchd starts it at boot: refused, nothing
    // done (a first install is the run sheet's B, never its D1).
    let launchd = l.root.join("Library/LaunchDaemons/dev.k5net.daemon.plist");
    if MAC {
        fs::create_dir_all(launchd.parent().unwrap()).unwrap();
        fs::write(&launchd, b"someone's").unwrap();
        let why = run(&l, &sys, &["--install", &tar_s, "--test-network"]).unwrap_err();
        assert!(why.contains("launchd starts it at every boot"), "{why}");
        assert!(
            fs::symlink_metadata(l.current()).is_err(),
            "installed anyway"
        );
        fs::remove_file(&launchd).unwrap();
    }
    let said = run(&l, &sys, &["--install", &tar_s, "--test-network"]).unwrap();
    assert!(said.contains("installed"), "{said}");
    assert_eq!(fs::read(l.bin_link()).unwrap(), b"program abcd0001");
    // Nothing starts the daemon at the next boot: on a Mac no property list where launchd
    // reads it, the staged one 0644 and said so; on Linux k5net.service written, never
    // enabled or started, no link in a target's wants.
    assert!(
        fs::symlink_metadata(&launchd).is_err(),
        "the first install put the property list where launchd starts it at boot"
    );
    if MAC {
        let staged = l.current().join("dev.k5net.daemon.plist");
        assert_eq!(
            fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(said.contains("staged, not started: "), "{said}");
    }
    assert!(
        !sys.calls.borrow().iter().any(|c| starts_the_daemon(c)),
        "the first install started the daemon, or set it to start: {:?}",
        sys.calls.borrow()
    );
    assert!(
        !l.root
            .join("etc/systemd/system/multi-user.target.wants/k5net.service")
            .exists()
    );
    // The units, from the package, 0644; on Linux systemd told.
    assert_eq!(
        fs::read(&unit).unwrap(),
        format!("[{unit_file}]").as_bytes()
    );
    assert_eq!(
        fs::metadata(&unit).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(
        fs::read(l.root.join(second_at)).unwrap(),
        format!("[{second_file}]").as_bytes()
    );
    assert!(
        !l.root
            .join("etc/systemd/system/k5net-signer.service")
            .exists()
    );
    assert_eq!(
        sys.calls
            .borrow()
            .iter()
            .any(|c| c == "systemctl daemon-reload"),
        !MAC
    );
    // Linux: names' units too (B1), and their path unit enabled after the reload.
    for f in ["k5net-hosts.path", "k5net-hosts.service"] {
        let at = l.root.join("etc/systemd/system").join(f);
        assert_eq!(
            fs::read(&at).ok(),
            (!MAC).then(|| format!("[{f}]").into_bytes())
        );
    }
    let calls = sys.calls.borrow().clone();
    let reload = calls.iter().position(|c| c == "systemctl daemon-reload");
    let enable = calls
        .iter()
        .position(|c| c == "systemctl enable --now k5net-hosts.path");
    assert_eq!(enable.is_some(), !MAC, "{calls:?}");
    assert!(enable >= reload, "{calls:?}");
    let why = run(&l, &sys, &["--install", &tar_s, "--test-network"]).unwrap_err();
    assert!(why.contains("installed already"), "{why}");
    let st = run(&l, &sys, &["--status"]).unwrap();
    assert!(
        st.contains("current: ") && st.contains("installed "),
        "{st}"
    );
    assert_eq!(hashes(&l), before);
    let _ = fs::remove_dir_all(&l.root);
}

/// `--adopt` judges the daemon before and after its restart through `current`: with no
/// daemon answering, it is refused and nothing is done (no versions, the unit as it
/// was). (The whole adopt, restarted and judged healthy, is the namespace test's.) An
/// upgrade while one is being judged is refused before anything.
#[test]
fn adopt_without_a_daemon_to_judge_does_nothing() {
    let l = root("adopt");
    let sys = Standin::default();
    let before = hashes(&l);
    fs::write(l.bin_link(), b"the v0.1 program").unwrap();
    fs::set_permissions(l.bin_link(), fs::Permissions::from_mode(0o755)).unwrap();
    let unit = l.root.join("etc/systemd/system/k5net.service");
    let text = "ExecStart=/usr/local/bin/k5net run --config /etc/k5net/k5net.conf\n";
    fs::write(&unit, text).unwrap();
    let conf = l.root.join("k5net.conf");
    fs::write(
        &conf,
        format!(
            "network-id {}\naddress 198.18.0.30\nmesh 198.18.0.0/24\nlisten 127.0.0.1:1\nmtu 1400\nrole member\nstate-dir {}\nsocket {}\nuser-socket off\nlog info\n",
            "0".repeat(64),
            l.root.join("var/lib/k5net").display(),
            l.root.join("k5net.sock").display()
        ),
    )
    .unwrap();
    let conf_s = conf.display().to_string();
    let why = run(&l, &sys, &["--adopt", "--config", &conf_s]).unwrap_err();
    assert!(why.contains("does not answer"), "{why}");
    assert!(!l.lib().exists(), "versions made on a refusal");
    assert_eq!(fs::read_to_string(&unit).unwrap(), text);
    assert_eq!(fs::read(l.bin_link()).unwrap(), b"the v0.1 program");
    // An upgrade while one is being judged: refused before anything.
    fs::create_dir_all(l.lib()).unwrap();
    fs::set_permissions(l.lib(), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(l.lib().join(PENDING), b"config x\nbaseline\n").unwrap();
    let tar = package(&l, "abcd0002").display().to_string();
    let why = run(&l, &sys, &[&tar, "--confirm", "0.0.0", "--config", &conf_s]).unwrap_err();
    assert!(why.contains("being judged"), "{why}");
    assert_eq!(hashes(&l), before);
    let _ = fs::remove_dir_all(&l.root);
}

/// Condition 5: on a Mac, the program's signature is verified strictly with a requirement
/// naming our team, then Gatekeeper's assessment, and only then the quarantine attribute
/// is removed, from the unpacked copy; no team compiled in, a refused signature or a
/// refusal by Gatekeeper: refused, nothing removed.
#[test]
fn a_mac_package_is_checked_by_team_and_gatekeeper_before_its_quarantine_goes() {
    struct Mac {
        calls: RefCell<Vec<String>>,
        refuse: &'static str,
    }
    impl System for Mac {
        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            self.calls
                .borrow_mut()
                .push(format!("{program} {}", args.join(" ")));
            if program == self.refuse {
                return Err(format!("{program}: refused"));
            }
            Ok(String::new())
        }
    }
    let l = root("mac");
    let pkg = l.root.join("pkg");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(pkg.join("k5net"), b"p").unwrap();
    let ok = Mac {
        calls: RefCell::default(),
        refuse: "",
    };
    mac_checks(&ok, &pkg, Some("ABCDE12345")).unwrap();
    let calls = ok.calls.borrow();
    assert!(calls[0].starts_with("codesign --verify --strict -R =anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\""), "{calls:?}");
    assert!(
        calls[1].starts_with("spctl --assess --type execute"),
        "{calls:?}"
    );
    assert!(
        calls[2..]
            .iter()
            .any(|c| c.starts_with("xattr -d com.apple.quarantine")),
        "{calls:?}"
    );
    for (team, refuse, says) in [
        (None, "", "no Developer ID team"),
        (Some("AB CD"), "", "not a Developer ID team"),
        (Some("ABCDE12345"), "codesign", "code signature"),
        (Some("ABCDE12345"), "spctl", "Gatekeeper"),
    ] {
        let s = Mac {
            calls: RefCell::default(),
            refuse,
        };
        let why = mac_checks(&s, &pkg, team).unwrap_err();
        assert!(why.contains(says), "{says}: {why}");
        assert!(
            !s.calls.borrow().iter().any(|c| c.starts_with("xattr -d")),
            "quarantine removed"
        );
    }
    let _ = fs::remove_dir_all(&l.root);
}

/// The signer: no upgrade while a next signer key is kept, or a re-root is held there.
#[test]
fn the_signer_is_not_upgraded_with_a_next_key_or_a_held_reroot() {
    let l = root("signer");
    let conf = l.root.join("signer.conf");
    fs::write(
        &conf,
        format!(
            "network-id {}\naddress 198.18.0.23\nmesh 198.18.0.0/24\nlisten 127.0.0.1:1\nmtu 1400\nrole signer\ntunnel off\nstate-dir {}\nsocket {}\nuser-socket off\nlog info\n",
            "0".repeat(64),
            l.root.join("var/lib/k5net").display(),
            l.root.join("k5net.sock").display()
        ),
    )
    .unwrap();
    let cfg = load_config(&conf).unwrap();
    signer_refusals(&cfg, "Signer: Running").unwrap();
    let why = signer_refusals(&cfg, "Signer: Running\nheld re-root ab left 100\n").unwrap_err();
    assert!(why.msg.contains("re-root is held"), "{}", why.msg);
    fs::write(l.root.join("var/lib/k5net/keys/signer-key-next"), b"next").unwrap();
    let why = signer_refusals(&cfg, "Signer: Running").unwrap_err();
    assert!(why.msg.contains("next signer key"), "{}", why.msg);
    let _ = fs::remove_dir_all(&l.root);
}

/// The fleet, standing in: the system's calls recorded; a daemon that answers healthy,
/// except while `current` names a version whose directory name holds `sick`; a clock
/// that runs only when slept on.
struct Fleet {
    calls: RefCell<Vec<String>>,
    clock: std::cell::Cell<u64>,
    layout: Layout,
    sick: &'static str,
}

impl System for Fleet {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        self.calls
            .borrow_mut()
            .push(format!("{program} {}", args.join(" ")));
        match args {
            ["version"] => {
                Ok("k5net 0.1.0 (release key: none, until the release-key ceremony)\n".into())
            }
            ["show", ..] => Ok("0\n".into()),
            _ => Ok(String::new()),
        }
    }

    fn look(&self, _cfg: &Config, _conf: &Path) -> Option<Facts> {
        let current = fs::read_link(self.layout.current())
            .map(|d| d.display().to_string())
            .unwrap_or_default();
        let healthy = Facts {
            running: true,
            tunnel_on: true,
            roster_epoch: 5,
            hub_sessions: 2,
            heartbeat_fresh: true,
            top: 100,
            ..Facts::default()
        };
        if !self.sick.is_empty() && current.contains(self.sick) {
            return Some(Facts {
                hub_sessions: 0,
                ..healthy
            });
        }
        Some(healthy)
    }

    fn sleep(&self, d: Duration) {
        self.clock.set(self.clock.get() + d.as_secs().max(1));
    }

    fn now(&self) -> u64 {
        self.clock.get()
    }
}

/// A package of `version`, its units, signed by the test key, as a .tar.gz.
fn versioned(l: &Layout, version: Version) -> PathBuf {
    let p = k5p_crypto::RustCrypto;
    let work = l.root.join(format!("work-{version}"));
    let pkg = work.join("k5net-pkg");
    fs::create_dir_all(&pkg).unwrap();
    let mut files = Vec::new();
    for (name, body) in [
        ("k5net", format!("program {version}")),
        ("k5net.service", "[k5net.service]".to_string()),
        ("journald@k5net.conf", "[journald]".to_string()),
        ("k5net-hosts.path", "[hosts path]".to_string()),
        ("k5net-hosts.service", "[hosts]".to_string()),
        ("dev.k5net.daemon.plist", "[plist]".to_string()),
        ("k5net.newsyslog.conf", "[newsyslog]".to_string()),
    ] {
        fs::write(pkg.join(name), &body).unwrap();
        fs::set_permissions(pkg.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        files.push((name.to_string(), p.hash(&[body.as_bytes()])));
    }
    files.sort();
    let m = release::Manifest {
        version,
        commit: format!("c0ffee{}{}{}", version.0, version.1, version.2),
        target: release::own_target().into(),
        rollback: true,
        keys: Vec::new(),
        formats: release::own_formats(),
        files,
    };
    let text = m.encode();
    let key = k5control::sig::HybridSecret::from_seed(&p, &release::TEST_SEED).unwrap();
    let sig = key
        .sign(
            release::LABEL,
            text.as_bytes(),
            k5control::sig::Rnd::fresh(&mut crate::tools::Os),
        )
        .unwrap();
    fs::write(pkg.join(release::MANIFEST), &text).unwrap();
    fs::write(pkg.join(release::SIGNATURE), &sig[..]).unwrap();
    let tar = l.root.join(format!("k5net-{version}.tar.gz"));
    assert!(
        std::process::Command::new("tar")
            .arg("-czf")
            .arg(&tar)
            .arg("-C")
            .arg(&work)
            .arg(".")
            .status()
            .unwrap()
            .success()
    );
    tar
}

/// A test network's roster in the scratch root's state directory, as a machine that
/// joined it by invite has it: every approval key a token key file's (alg 1), and no
/// test-network mark (only machines started from entry 0 get one).
fn joined_test_network(l: &Layout) {
    let p = k5p_crypto::RustCrypto;
    let tokens: Vec<crate::tools::Token> = (0x51u8..=0x53)
        .map(|n| {
            let f = l.root.join(format!("token-{n:x}"));
            let mut b = vec![crate::tools::TOKEN_FILE_VERSION];
            b.extend_from_slice(&[n; 32]);
            fs::write(&f, &b).unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
            crate::tools::Token::read(&p, &f).unwrap()
        })
        .collect();
    let records: Vec<_> = tokens.iter().map(|t| t.record).collect();
    let (_, m) = crate::tools::approver::tests::network_signed(&records, |r, digest| {
        tokens
            .iter()
            .find(|t| &t.record == r)
            .unwrap()
            .sign(digest)
            .unwrap()
    });
    assert!(crate::tools::network::is_test_network(m.log().state()));
    save_roster(l, &m);
}

/// `m`'s roster as the daemon saves it, in the scratch root's state directory.
fn save_roster(l: &Layout, m: &k5roster::reroot::Machine) {
    let p = k5p_crypto::RustCrypto;
    let dir = l.root.join("var/lib/k5net");
    fs::write(dir.join("state"), k5node::files::state(&p, &m.saved())).unwrap();
    assert!(!dir.join(crate::tools::TEST_NETWORK_FILE).exists());
}

/// A member's configuration in the scratch root, on a test network (its roster's, as a
/// machine that joined by invite has it).
fn member_conf(l: &Layout) -> String {
    joined_test_network(l);
    let conf = l.root.join("k5net.conf");
    fs::write(
        &conf,
        format!(
            "network-id {}\naddress 198.18.0.30\nmesh 198.18.0.0/24\nlisten 127.0.0.1:1\nmtu 1400\nrole member\nstate-dir {}\nsocket {}\nuser-socket off\nlog info\n",
            "0".repeat(64),
            l.root.join("var/lib/k5net").display(),
            l.root.join("k5net.sock").display()
        ),
    )
    .unwrap();
    conf.display().to_string()
}

/// The whole flow, unprivileged, against a stand-in system, daemon and clock: a first
/// install (1.0.0); an upgrade to 1.1.0, shown first and done with --confirm, the watcher
/// started from the version before, then the watcher (as its transient unit would run
/// it) restarts the service, finds it healthy and commits; an upgrade to 1.2.0, whose
/// daemon never reaches a hub, rolled back by the watcher at 120 s on its clock, and the
/// previous version healthy again; an older version refused; the status and the log say
/// it all; keys and state untouched throughout.
#[test]
fn an_upgrade_is_committed_and_a_broken_one_rolled_back_by_its_watcher() {
    let l = root("flow");
    let conf = member_conf(&l);
    let fleet = Fleet {
        calls: RefCell::default(),
        clock: std::cell::Cell::new(0),
        layout: l.clone(),
        sick: "1.2.0",
    };
    let before = hashes(&l);
    let go = |args: &[&str]| run_with(&l, &fleet, args);
    let pkg = |v: Version| versioned(&l, v).display().to_string();

    let p1 = pkg(Version(1, 0, 0));
    go(&["--install", &p1, "--test-network"]).unwrap();

    // 1.1.0: shown, then done; the watcher from 1.0.0's directory.
    let p2 = pkg(Version(1, 1, 0));
    let shown = go(&[&p2, "--config", &conf]).unwrap();
    assert!(shown.contains("--confirm 1.1.0"), "{shown}");
    assert!(
        fs::read_link(l.current())
            .unwrap()
            .to_string_lossy()
            .contains("1.0.0")
    );
    go(&[&p2, "--confirm", "1.1.0", "--config", &conf]).unwrap();
    let watcher = if MAC {
        "launchctl submit -l dev.k5net.upgrade-watch"
    } else {
        "systemd-run --unit=k5net-upgrade-watch"
    };
    let started =
        fleet.calls.borrow().iter().any(|c| {
            c.starts_with(watcher) && c.contains("1.0.0-") && c.contains("upgrade --watch")
        });
    assert!(started, "{:?}", fleet.calls.borrow());
    let said = go(&["--watch", "--config", &conf]).unwrap();
    assert!(said.contains("committed"), "{said}");
    assert!(
        fs::read_link(l.current())
            .unwrap()
            .to_string_lossy()
            .contains("1.1.0")
    );
    assert!(
        fs::read_link(l.previous())
            .unwrap()
            .to_string_lossy()
            .contains("1.0.0")
    );
    assert!(!l.lib().join(PENDING).exists());

    // 1.2.0: never healthy; rolled back at the limit, on the watcher's clock.
    let p3 = pkg(Version(1, 2, 0));
    go(&[&p3, "--confirm", "1.2.0", "--config", &conf]).unwrap();
    let t0 = fleet.clock.get();
    let said = go(&["--watch", "--config", &conf]).unwrap();
    assert!(said.contains("rolled back"), "{said}");
    assert!(said.contains("session with a hub"), "{said}");
    assert!(
        fleet.clock.get() - t0 >= 120,
        "rolled back before the limit"
    );
    assert!(
        fs::read_link(l.current())
            .unwrap()
            .to_string_lossy()
            .contains("1.1.0")
    );
    let restarts = fleet
        .calls
        .borrow()
        .iter()
        .filter(|c| *c == restart_call())
        .count();
    assert_eq!(restarts, 3, "the watcher restarts: 1.1.0, 1.2.0, and back");

    // Older than what runs: refused.
    let why = go(&[
        &pkg(Version(1, 0, 5)),
        "--confirm",
        "1.0.5",
        "--config",
        &conf,
    ])
    .unwrap_err();
    assert!(why.contains("not newer"), "{why}");

    let st = go(&["--status"]).unwrap();
    for said in [
        "installed 1.0.0",
        "committed",
        "rolling back",
        "rolled back",
    ] {
        assert!(st.contains(said), "{said:?} not in the status:\n{st}");
    }
    assert_eq!(hashes(&l), before, "keys or state touched");
    let _ = fs::remove_dir_all(&l.root);
}

/// The whole adopt, unprivileged: the v0.1 program copied into versions, the unit
/// rewritten to start `current`, systemd reloaded and the service restarted through it,
/// and judged healthy; keys and state untouched.
#[test]
fn adopt_restarts_through_current_and_is_judged_healthy() {
    let l = root("adoptflow");
    let conf = member_conf(&l);
    let fleet = Fleet {
        calls: RefCell::default(),
        clock: std::cell::Cell::new(0),
        layout: l.clone(),
        sick: "",
    };
    let before = hashes(&l);
    fs::write(l.bin_link(), b"the v0.1 program").unwrap();
    fs::set_permissions(l.bin_link(), fs::Permissions::from_mode(0o755)).unwrap();
    // The unit as a v0.1 install has it (Linux's unit, or the Mac's property list).
    let (unit_at, old, new) = if MAC {
        (
            "Library/LaunchDaemons/dev.k5net.daemon.plist",
            "<string>/usr/local/bin/k5net</string>\n",
            "<string>/usr/local/lib/k5net/current/k5net</string>\n",
        )
    } else {
        (
            "etc/systemd/system/k5net.service",
            "ExecStart=/usr/local/bin/k5net run --config /etc/k5net/k5net.conf\n",
            "ExecStart=/usr/local/lib/k5net/current/k5net run --config /etc/k5net/k5net.conf\n",
        )
    };
    let unit = l.root.join(unit_at);
    fs::create_dir_all(unit.parent().unwrap()).unwrap();
    fs::write(&unit, old).unwrap();
    // Linux: names' oneshot, as a kit made before it started `current` wrote it.
    let hosts = l.root.join("etc/systemd/system/k5net-hosts.service");
    let hosts_old = "ExecStart=/usr/local/bin/k5net hosts-apply --config /etc/k5net/k5net.conf\n";
    if !MAC {
        fs::write(&hosts, hosts_old).unwrap();
    }
    let said = run_with(&l, &fleet, &["--adopt", "--config", &conf]).unwrap();
    assert!(said.contains("is healthy"), "{said}");
    assert_eq!(fs::read_to_string(&unit).unwrap(), new);
    if !MAC {
        assert_eq!(
            fs::read_to_string(&hosts).unwrap(),
            "ExecStart=/usr/local/lib/k5net/current/k5net hosts-apply --config /etc/k5net/k5net.conf\n"
        );
    }
    // Restarted through it: systemd reloaded, then the service restarted; or the job
    // booted out, then bootstrapped from the rewritten property list.
    let calls = fleet.calls.borrow().clone();
    let (first, then) = if MAC {
        (
            "launchctl bootout system/dev.k5net.daemon".to_string(),
            format!("launchctl bootstrap system /{unit_at}"),
        )
    } else {
        (
            "systemctl daemon-reload".to_string(),
            "systemctl restart k5net.service".to_string(),
        )
    };
    let reload = calls.iter().position(|c| *c == first).unwrap();
    let restart = calls.iter().position(|c| *c == then).unwrap();
    assert!(reload < restart, "{calls:?}");
    assert_eq!(fs::read(l.bin_link()).unwrap(), b"the v0.1 program");
    assert_eq!(hashes(&l), before);
    let _ = fs::remove_dir_all(&l.root);
}

/// One command, as an operator runs it. Refused for the upgrade's lock, it is run again,
/// bounded at 5 s: no other upgrade runs in these tests (each has its own root), and the
/// lock the command before let go may still be shared for about 1 ms by a child process
/// another test thread starts in that instant (`install::tests::one_upgrade_at_a_time`).
/// The lock is refused before anything is done, so the command runs again from the start.
fn run_with(l: &Layout, sys: &dyn System, args: &[&str]) -> Result<String, String> {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let start = std::time::Instant::now();
    loop {
        let mut out = Vec::new();
        match main_with(&args, &mut out, sys, l) {
            Ok(()) => return Ok(String::from_utf8(out).unwrap()),
            Err(f)
                if (f.msg.contains("another upgrade is being judged")
                    || f.msg.contains("the upgrade's lock is not let go"))
                    && start.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(f) => return Err(f.msg),
        }
    }
}

/// An upgrade is on a test network by the machine's own verified roster, not by the
/// test-network mark: a roster whose approval keys are approver Macs' (alg 2) is a real
/// network's even with a mark file beside it, and a test-key package is refused there; no
/// roster at all, the same; a test network's roster with no mark (a machine that joined
/// by invite, the rehearsal's MEMBER) takes it.
#[test]
fn a_test_network_is_the_rosters_not_the_marks() {
    let l = root("roster");
    let conf = member_conf(&l);
    let sys = Standin::default();
    let go = |args: &[&str]| run(&l, &sys, args);
    let p1 = versioned(&l, Version(1, 0, 0)).display().to_string();
    go(&["--install", &p1, "--test-network"]).unwrap();
    let p2 = versioned(&l, Version(1, 1, 0)).display().to_string();
    // Joined by invite: no mark, and the test key taken (shown, nothing done yet).
    let shown = go(&[&p2, "--config", &conf]).unwrap();
    assert!(
        shown.contains("signed by the TEST key") && shown.contains("--confirm 1.1.0"),
        "{shown}"
    );
    // A real network's roster, a mark beside it: refused.
    let (a, b) = (
        crate::tools::approver::tests::SoftKey::new(0x61),
        crate::tools::approver::tests::SoftKey::new(0x62),
    );
    let (_, real) = crate::tools::approver::tests::network(&[&a, &b]);
    save_roster(&l, &real);
    let dir = l.root.join("var/lib/k5net");
    crate::tools::write_test_network_mark(&dir, &real.log().network_id()).unwrap();
    let why = go(&[&p2, "--config", &conf]).unwrap_err();
    assert!(why.contains("roster is not a test network's"), "{why}");
    // No roster: refused.
    fs::remove_file(dir.join("state")).unwrap();
    let why = go(&[&p2, "--config", &conf]).unwrap_err();
    assert!(why.contains("roster is not a test network's"), "{why}");
    assert!(
        fs::read_link(l.current())
            .unwrap()
            .to_string_lossy()
            .contains("1.0.0")
    );
    let _ = fs::remove_dir_all(&l.root);
}

/// Every unit we ship that starts the program starts `current/k5net` (the Kessel
/// release review's condition 1), and the upgrade tool knows each one: every service, property
/// list and path unit in src/units is one a first install writes, every service and
/// property list one adopt rewrites, and no unit names /usr/local/bin/k5net. A new unit
/// that misses any of these fails here. (The scripts beside them, k5net-remove and the
/// Mac's user script, run whatever is installed and are not units.)
#[test]
fn every_unit_we_ship_starts_current_and_the_tool_knows_it() {
    const CURRENT: &str = "/usr/local/lib/k5net/current/k5net";
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/units");
    let written: Vec<&str> = [(false, false), (true, false), (false, true)]
        .into_iter()
        .flat_map(|(signer, mac)| units_for(signer, mac))
        .map(|(file, _)| file)
        .chain(staged_for(true))
        .collect();
    let adopted = program_units();
    let mut starters = Vec::new();
    for e in fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if name == "k5net-remove" || name.ends_with(".sh") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert!(
            !lines.iter().any(|l| l.contains("/usr/local/bin/k5net")),
            "{name} names /usr/local/bin/k5net"
        );
        // The programs it starts: a systemd unit's Exec lines (their prefixes taken off),
        // or a property list's first program argument.
        let programs: Vec<String> = if name.ends_with(".plist") {
            let at = lines
                .iter()
                .position(|l| *l == "<key>ProgramArguments</key>")
                .unwrap_or_else(|| panic!("{name}: no ProgramArguments"));
            let first = lines[at..]
                .iter()
                .find(|l| l.starts_with("<string>"))
                .unwrap_or_else(|| panic!("{name}: no program"));
            vec![
                first
                    .trim_start_matches("<string>")
                    .trim_end_matches("</string>")
                    .to_string(),
            ]
        } else {
            lines
                .iter()
                .filter_map(|l| l.split_once('='))
                .filter(|(key, _)| key.starts_with("Exec"))
                .filter_map(|(_, v)| {
                    v.trim_start_matches(['-', '@', ':', '+', '!'])
                        .split_whitespace()
                        .next()
                        .map(str::to_string)
                })
                .collect()
        };
        for p in &programs {
            assert_eq!(p, CURRENT, "{name} starts {p}");
        }
        if name.ends_with(".service") || name.ends_with(".plist") {
            assert!(!programs.is_empty(), "{name} starts nothing");
            assert!(
                written.contains(&name.as_str()),
                "{name}: no first install writes it"
            );
            assert!(
                adopted.iter().any(|to| to.ends_with(&format!("/{name}"))),
                "{name}: adopt does not rewrite it"
            );
            starters.push(name);
        } else if name.ends_with(".path") {
            assert!(
                written.contains(&name.as_str()),
                "{name}: no first install writes it"
            );
        } else {
            assert!(
                programs.is_empty(),
                "{name}: not a service, and it starts {programs:?}"
            );
        }
    }
    starters.sort();
    assert_eq!(
        starters,
        [
            "dev.k5net.daemon.plist",
            "k5net-hosts.service",
            "k5net-signer.service",
            "k5net.service"
        ]
    );
}
