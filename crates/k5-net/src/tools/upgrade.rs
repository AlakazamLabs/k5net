//! `k5net upgrade` (milestone 6): a first install, the adopting of a v0.1
//! install, the upgrade with its watcher, the manual rollback, and the status.
//!
//! ```text
//! k5net upgrade --install <package.tar.gz> [--test-network]
//! k5net upgrade --adopt [--config PATH]
//! k5net upgrade <package.tar.gz> --confirm <version> [--confirm-no-rollback] [--config PATH]
//! k5net upgrade --rollback [--config PATH]
//! k5net upgrade --status
//! ```
//!
//! **The upgrade**, in this order, under the lock ([`crate::install::lock`]): the
//! package staged and checked (exactly its manifest, signed by a key this build trusts);
//! judged (newer; the test key on a test network only; the formats on disk read by the
//! new program; "no automatic rollback" confirmed a second time); on the signer, refused
//! while a next signer key is kept or a re-root is held there; a baseline taken from the
//! running daemon ([`crate::upgrade::read_facts`]); the version installed and switched to;
//! the baseline and what the watcher needs written to `upgrade.pending`; then the watcher
//! started outside the service (Linux: a transient unit, `systemd-run`; macOS: a launchd
//! job), from the version that ran before the switch, never the new one. **The watcher**
//! takes the lock, restarts the service, looks every 2 seconds, and commits, rolls back
//! or stops as [`crate::upgrade::Watcher`] says; each outcome is one line of the
//! upgrades' log. Keys and state are never written: the daemon's own files are read only
//! by the daemon; this reads the test network's mark and whether a next signer key is
//! kept, nothing else.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{Fail, Opts, load_config};
use crate::config::{Config, Role as ConfigRole};
use crate::install::{self, Layout};
use crate::release::{self, Version};
use crate::upgrade::{self, Action, Facts, Look, Outcome, Role, Watcher};

/// The usage.
pub const USAGE: &str = "\
usage (as root):
  k5net upgrade --install <package.tar.gz> [--signer] [--test-network]
                                                 a first install, in versions, with its units
  k5net upgrade --adopt [--config PATH]          a v0.1 install (the program a file in
                                                 /usr/local/bin) moved to the versions' layout
  k5net upgrade <package.tar.gz> --confirm <version> [--confirm-no-rollback] [--config PATH]
                                                 the upgrade: checked, switched, watched; rolled
                                                 back by itself if not healthy in time
  k5net upgrade --rollback [--config PATH]       back to the previous version, by hand
  k5net upgrade --status                         the versions, and the last upgrades";

/// The file the upgrade leaves its watcher: the baseline and what it needs.
pub const PENDING: &str = "upgrade.pending";

/// What the operating system is asked to do, the daemon looked at, and the clock: the
/// program's, or stand-ins in tests (a stand-in daemon, a stand-in clock).
pub trait System {
    /// Runs `program` with `args`: its standard output, or why it failed.
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String>;

    /// One look at the daemon of `conf` ([`look_at`]).
    fn look(&self, cfg: &Config, conf: &Path) -> Option<Facts> {
        look_at(cfg, conf)
    }

    /// Waits.
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }

    /// Seconds on a monotonic clock.
    fn now(&self) -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_secs()
    }
}

/// The real system.
pub struct Os;

impl System for Os {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let out = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|e| format!("{program}: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

/// The service a machine of this configuration runs as, and how to restart it and count
/// its restarts.
fn service(cfg: &Config) -> &'static str {
    if cfg!(target_os = "macos") {
        "system/dev.k5net.daemon"
    } else if matches!(cfg.role, ConfigRole::Signer) {
        "k5net-signer.service"
    } else {
        "k5net.service"
    }
}

fn restart(sys: &dyn System, unit: &str) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        sys.run("launchctl", &["kickstart", "-k", unit]).map(|_| ())
    } else {
        sys.run("systemctl", &["restart", unit]).map(|_| ())
    }
}

/// How many times the service's process has been started again by its manager.
fn restarts(sys: &dyn System, unit: &str) -> u32 {
    let n = |s: &str| s.trim().parse::<u32>().unwrap_or(0);
    if cfg!(target_os = "macos") {
        sys.run("launchctl", &["print", unit]).map_or(0, |t| {
            t.lines()
                .find_map(|l| l.trim().strip_prefix("runs = "))
                .map_or(0, n)
        })
    } else {
        sys.run("systemctl", &["show", "-p", "NRestarts", "--value", unit])
            .map_or(0, |t| n(&t))
    }
}

fn role(cfg: &Config) -> Role {
    match cfg.role {
        ConfigRole::Signer => Role::Signer,
        ConfigRole::Hub => Role::Hub,
        ConfigRole::Member => Role::Member,
    }
}

/// One look at the daemon of `conf`: doctor, status and node-status through its control
/// socket, and on the signer `key --signer --check`. `None` if the socket did not answer.
pub fn look_at(cfg: &Config, conf: &Path) -> Option<Facts> {
    let socket = cfg.socket.display().to_string();
    let ask = |what: &str| -> Option<String> {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = k5net_ctl::cli::run(
            &["--socket".to_string(), socket.clone(), what.to_string()],
            &mut out,
            &mut err,
        );
        (code == 0 || code == 1).then(|| String::from_utf8_lossy(&out).into_owned())
    };
    let doctor = ask("doctor")?;
    let status = ask("status")?;
    let node = ask("node-status")?;
    let key_ok = matches!(cfg.role, ConfigRole::Signer)
        && crate::run::main(&[
            "key".into(),
            "--signer".into(),
            "--check".into(),
            "--config".into(),
            conf.display().to_string(),
        ]) == 0;
    Some(upgrade::read_facts(&doctor, &status, &node, key_ok))
}

/// The version that runs: from its directory's manifest, else its name (`<version>-…`).
fn current_version(layout: &Layout) -> Result<Version, String> {
    let dir = fs::read_link(layout.current()).map_err(|e| {
        format!(
            "{}: {e}: not installed in versions (`--adopt` or `--install`)",
            layout.current().display()
        )
    })?;
    if let Ok(text) = fs::read_to_string(dir.join(release::MANIFEST)) {
        return Ok(release::Manifest::decode(&text)?.version);
    }
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Version::parse(name.split('-').next().unwrap_or(""))
}

fn log(layout: &Layout, line: &str) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let path = layout.log_file();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .open(&path)
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let _ = writeln!(f, "{now} {line}");
        let _ = f.sync_all();
    }
}

/// The signer's refusals: no upgrade while a next signer key is kept
/// (between a retiring re-root and its promotion) or a re-root is held there.
fn signer_refusals(cfg: &Config, node_status: &str) -> Result<(), Fail> {
    if !matches!(cfg.role, ConfigRole::Signer) {
        return Ok(());
    }
    let next_file = cfg.state_dir.join("keys").join("signer-key-next");
    let next_cred = cfg.signer_credential.with_file_name("signer-key-next.cred");
    if next_file.exists() || next_cred.exists() {
        return Err(Fail::no(
            "a next signer key is kept on this host (a retiring re-root not yet promoted, run \
             sheet R10): upgrade after the promotion. Nothing was done",
        ));
    }
    if node_status.lines().any(|l| l.starts_with("held re-root ")) {
        return Err(Fail::no(
            "a re-root is held on this signer: upgrade after its hold has ended. Nothing was done",
        ));
    }
    Ok(())
}

/// `k5net upgrade …`.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    // A test build may be pointed at a scratch root (`--root DIR`, owned by whoever owns
    // DIR), so a test job runs its checks without being root (dist/v0.1/test/
    // upgrade-kit-check.sh); a release build upgrades `/` and nothing else.
    if let Some(at) = args.iter().position(|a| a == "--root") {
        #[cfg(any(test, feature = "dev-release-test-key"))]
        {
            use std::os::unix::fs::MetadataExt as _;
            let dir = args.get(at + 1).ok_or_else(|| Fail::usage(USAGE))?;
            let owner = fs::metadata(dir)
                .map_err(|e| Fail::no(format!("--root {dir}: {e}")))?
                .uid();
            let mut rest = args.to_vec();
            rest.drain(at..at + 2);
            let layout = Layout {
                root: PathBuf::from(dir),
                owner,
            };
            return main_with(&rest, out, &Os, &layout);
        }
        #[cfg(not(any(test, feature = "dev-release-test-key")))]
        {
            let _ = at;
            return Err(Fail::no(
                "--root: a test build's alone (dev-release-test-key); a release build upgrades \
                 / and nothing else",
            ));
        }
    }
    main_with(args, out, &Os, &Layout::system())
}

/// [`main`] with the system and the layout given (tests: a stand-in, a scratch root).
pub fn main_with(
    args: &[String],
    out: &mut dyn Write,
    sys: &dyn System,
    layout: &Layout,
) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    let o = Opts::parse(
        args,
        &["install", "confirm", "config"],
        &[
            "adopt",
            "rollback",
            "status",
            "watch",
            "confirm-no-rollback",
            "test-network",
            "signer",
        ],
    )?;
    if o.has("status") {
        return status(layout, out);
    }
    if let Some(tar) = o.one("install")? {
        return first_install(
            &p,
            sys,
            layout,
            Path::new(tar),
            o.has("test-network"),
            o.has("signer"),
            out,
        );
    }
    let conf = o.config()?;
    let cfg = load_config(&conf)?;
    if o.has("adopt") {
        return adopt(&p, sys, layout, &cfg, &conf, out);
    }
    if o.has("watch") {
        return watch(sys, layout, &cfg, &conf, out);
    }
    if o.has("rollback") {
        let _lock = install::lock(layout).map_err(Fail::no)?;
        let to = install::switch_back(layout).map_err(Fail::no)?;
        restart(sys, service(&cfg)).map_err(Fail::no)?;
        log(layout, &format!("rollback by hand to {}", to.display()));
        let _ = writeln!(out, "back to {}; the service restarted", to.display());
        return Ok(());
    }
    let [tar] = &o.words[..] else {
        return Err(Fail::usage(USAGE));
    };
    upgrade_to(&p, sys, layout, &cfg, &conf, Path::new(tar), &o, out)
}

fn status(layout: &Layout, out: &mut dyn Write) -> Result<(), Fail> {
    for (name, link) in [
        ("current", layout.current()),
        ("previous", layout.previous()),
    ] {
        let _ = writeln!(
            out,
            "{name}: {}",
            fs::read_link(&link).map_or("none".into(), |d| d.display().to_string())
        );
    }
    if layout.lib().join(PENDING).exists() {
        let _ = writeln!(out, "an upgrade is being judged by its watcher");
    }
    let log_text = fs::read_to_string(layout.log_file()).unwrap_or_default();
    let lines: Vec<&str> = log_text.lines().collect();
    for l in &lines[lines.len().saturating_sub(10)..] {
        let _ = writeln!(out, "  {l}");
    }
    Ok(())
}

/// The units a first install writes, from the package (`--install` is B1
/// in one command): each `(the package's file, where it goes)`, for this host and role.
/// The Mac's property list is not one: it stays staged ([`staged_for`]).
fn units_for(signer: bool, mac: bool) -> Vec<(&'static str, &'static str)> {
    if mac {
        vec![("k5net.newsyslog.conf", "etc/newsyslog.d/k5net.conf")]
    } else if signer {
        vec![
            (
                "k5net-signer.service",
                "etc/systemd/system/k5net-signer.service",
            ),
            ("journald@k5net.conf", "etc/systemd/journald@k5net.conf"),
        ]
    } else {
        vec![
            ("k5net.service", "etc/systemd/system/k5net.service"),
            ("journald@k5net.conf", "etc/systemd/journald@k5net.conf"),
            ("k5net-hosts.path", "etc/systemd/system/k5net-hosts.path"),
            (
                "k5net-hosts.service",
                "etc/systemd/system/k5net-hosts.service",
            ),
        ]
    }
}

/// Where launchd reads the Mac's property list (and starts the daemon at every boot):
/// the run sheet's D1 (E4 on a joining member) installs the staged copy here; a v0.1
/// install has it here from its older B1.
const LAUNCHD_PLIST_AT: &str = "Library/LaunchDaemons/dev.k5net.daemon.plist";

/// The package's files a first install needs and leaves staged in the version directory
/// (as every version directory holds the whole package), never where they take effect:
/// on a Mac the property list, since launchd starts whatever is in
/// `/Library/LaunchDaemons` at every boot and a machine has no network before the run
/// sheet's D. Linux's unit is written but not enabled, so it has none.
fn staged_for(mac: bool) -> Vec<&'static str> {
    if mac {
        vec!["dev.k5net.daemon.plist"]
    } else {
        Vec::new()
    }
}

/// The units that start the program (each must start `current/k5net`, the Kessel
/// release review's condition 1): every service a first install writes, for any role and host,
/// and the Mac's property list where launchd reads it. Adopt rewrites these.
fn program_units() -> Vec<&'static str> {
    let mut all = Vec::new();
    for (signer, mac) in [(false, false), (true, false), (false, true)] {
        for (_, to) in units_for(signer, mac) {
            if (to.ends_with(".service") || to.ends_with(".plist")) && !all.contains(&to) {
                all.push(to);
            }
        }
    }
    all.push(LAUNCHD_PLIST_AT);
    all
}

/// The Mac's checks of a staged package (the release review's condition 5): the program's
/// code signature, strictly, with a requirement that names our Developer ID team (a valid
/// signature alone is not enough), and Gatekeeper's assessment; only then the quarantine
/// attribute removed, and from the unpacked copy only.
pub fn mac_checks(sys: &dyn System, package: &Path, team: Option<&str>) -> Result<(), String> {
    let team = team.ok_or(
        "no Developer ID team is compiled into this build (K5NET_TEAM_ID): a Mac package \
         can't be checked, and isn't installed",
    )?;
    if team.is_empty() || !team.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(format!("{team}: not a Developer ID team"));
    }
    let program = package.join("k5net").display().to_string();
    let requirement =
        format!("=anchor apple generic and certificate leaf[subject.OU] = \"{team}\"");
    sys.run(
        "codesign",
        &["--verify", "--strict", "-R", &requirement, &program],
    )
    .map_err(|why| format!("the program's code signature: {why}"))?;
    sys.run("spctl", &["--assess", "--type", "execute", &program])
        .map_err(|why| format!("Gatekeeper refuses the program: {why}"))?;
    for e in fs::read_dir(package).map_err(|e| format!("{}: {e}", package.display()))? {
        let path = e.map_err(|e| e.to_string())?.path().display().to_string();
        if sys
            .run("xattr", &["-p", "com.apple.quarantine", &path])
            .is_ok()
        {
            sys.run("xattr", &["-d", "com.apple.quarantine", &path])?;
        }
    }
    Ok(())
}

/// The Developer ID team this build pins (`K5NET_TEAM_ID` at build).
#[cfg(not(test))]
fn team() -> Option<&'static str> {
    option_env!("K5NET_TEAM_ID")
}

/// In the unit tests only, a stand-in team for the stand-in `codesign` (never in a
/// release build; the refusal with no team is tested on `mac_checks` itself).
#[cfg(test)]
fn team() -> Option<&'static str> {
    Some("TESTTEAM01")
}

#[allow(clippy::too_many_arguments)]
fn first_install<P: k5p_crypto::Provider>(
    p: &P,
    sys: &dyn System,
    layout: &Layout,
    tar: &Path,
    test_network: bool,
    signer: bool,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    use std::os::unix::fs::DirBuilderExt as _;
    if fs::symlink_metadata(layout.current()).is_ok()
        || fs::symlink_metadata(layout.bin_link()).is_ok()
    {
        return Err(Fail::no(
            "k5net is installed already: `k5net upgrade <package>` (or `--adopt` for a v0.1 \
             install). Nothing was done",
        ));
    }
    let mac = cfg!(target_os = "macos");
    let units = units_for(signer, mac);
    let staged_files = staged_for(mac);
    for (_, to) in &units {
        let to = layout.root.join(to);
        if fs::symlink_metadata(&to).is_ok() {
            return Err(Fail::no(format!(
                "{} exists: a first install never writes over a unit. Nothing was done",
                to.display()
            )));
        }
    }
    if mac {
        let at = layout.root.join(LAUNCHD_PLIST_AT);
        if fs::symlink_metadata(&at).is_ok() {
            return Err(Fail::no(format!(
                "{} exists: launchd starts it at every boot, and a first install is not a \
                 start (the run sheet's D1 is). Nothing was done",
                at.display()
            )));
        }
    }
    if fs::symlink_metadata(layout.lib()).is_err() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(layout.lib())
            .map_err(|e| Fail::no(format!("{}: {e}", layout.lib().display())))?;
    }
    let _lock = install::lock(layout).map_err(Fail::no)?;
    let keys = release::trusted_or_why(
        p,
        test_network,
        "a first install on a test network says so (--test-network)",
    )
    .map_err(Fail::no)?;
    let staged = install::stage(p, layout, tar, &keys).map_err(Fail::no)?;
    if staged.kind == release::KeyKind::Test && !test_network {
        let _ = fs::remove_dir_all(&staged.dir);
        return Err(Fail::no(
            "a test-key package installs on a test network only",
        ));
    }
    if mac && let Err(why) = mac_checks(sys, &staged.package, team()) {
        let _ = fs::remove_dir_all(&staged.dir);
        return Err(Fail::no(format!("{why}. Nothing was done")));
    }
    for from in units.iter().map(|(from, _)| from).chain(&staged_files) {
        if !staged.manifest.files.iter().any(|(f, _)| f == from) {
            let _ = fs::remove_dir_all(&staged.dir);
            return Err(Fail::no(format!(
                "the package holds no {from}: not a package for this host. Nothing was done"
            )));
        }
    }
    let version = staged.manifest.version;
    let dir = install::install(layout, staged).map_err(Fail::no)?;
    install::switch(layout, &dir).map_err(Fail::no)?;
    // The units, from the verified package, 0644 (B1's `install -m 0644` lines).
    for (from, to) in &units {
        let to = layout.root.join(to);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| Fail::no(format!("{}: {e}", parent.display())))?;
        }
        fs::copy(dir.join(from), &to).map_err(|e| Fail::no(format!("{}: {e}", to.display())))?;
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&to, fs::Permissions::from_mode(0o644))
                .map_err(|e| Fail::no(format!("{}: {e}", to.display())))?;
        }
    }
    // Staged, 0644 as B1's `install -m 0644` leaves it: in the version directory, from the
    // verified package (install::install put it there), where nothing starts it.
    for f in &staged_files {
        use std::os::unix::fs::PermissionsExt as _;
        let at = dir.join(f);
        fs::set_permissions(&at, fs::Permissions::from_mode(0o644))
            .map_err(|e| Fail::no(format!("{}: {e}", at.display())))?;
    }
    if !mac {
        sys.run("systemctl", &["daemon-reload"]).map_err(Fail::no)?;
        // Names (B1): the path unit starts the hosts oneshot when the daemon's block changes.
        if units.iter().any(|(f, _)| *f == "k5net-hosts.path") {
            sys.run("systemctl", &["enable", "--now", "k5net-hosts.path"])
                .map_err(Fail::no)?;
        }
    }
    log(layout, &format!("installed {version} in {}", dir.display()));
    let _ = writeln!(
        out,
        "installed: version {version} in {}, `current` names it; the units written: {}",
        dir.display(),
        units
            .iter()
            .map(|(_, t)| format!("/{t}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    for f in &staged_files {
        let _ = writeln!(
            out,
            "staged, not started: {} (nothing starts it at boot; the run sheet's D1 installs \
             it as /{LAUNCHD_PLIST_AT})",
            dir.join(f).display()
        );
    }
    Ok(())
}

fn adopt<P: k5p_crypto::Provider>(
    p: &P,
    sys: &dyn System,
    layout: &Layout,
    cfg: &Config,
    conf: &Path,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let bin = layout.bin_link();
    let said = sys
        .run(&bin.display().to_string(), &["version"])
        .map_err(Fail::no)?;
    // `k5net <version>`, and from a build that names its keys, ` (release key: …)` after.
    let old =
        Version::parse(said.split_whitespace().nth(1).unwrap_or(said.trim())).map_err(Fail::no)?;
    // The program's file is checked before anything is made (as `install::adopt` does);
    // the versions' directory is made for the lock.
    let meta =
        fs::symlink_metadata(&bin).map_err(|e| Fail::no(format!("{}: {e}", bin.display())))?;
    if meta.file_type().is_symlink() {
        return Err(Fail::no("this install is adopted already (nothing done)"));
    }
    install::check_owned(layout, &bin).map_err(Fail::no)?;
    // The baseline, just before (the same judge as an upgrade's).
    let before = sys.look(cfg, conf).ok_or_else(|| {
        Fail::no(
            "the daemon does not answer on its control socket: start it first, so the adopt \
             can be judged. Nothing was done",
        )
    })?;
    if fs::symlink_metadata(layout.lib()).is_err() {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(layout.lib())
            .map_err(|e| Fail::no(format!("{}: {e}", layout.lib().display())))?;
    }
    let _lock = install::lock(layout).map_err(Fail::no)?;
    let dir = install::adopt(p, layout, old).map_err(Fail::no)?;
    // The units start `current` from now on (the release review's condition 1).
    let current = "/usr/local/lib/k5net/current/k5net";
    let mut units = Vec::new();
    for unit in program_units() {
        let path = layout.root.join(unit);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if text.contains("/usr/local/bin/k5net") {
            let new = text.replace("/usr/local/bin/k5net", current);
            fs::write(&path, new).map_err(|e| Fail::no(format!("{}: {e}", path.display())))?;
            units.push(unit);
        }
    }
    // Restarted through `current` now, so the gap closes at the adopt.
    if units.iter().any(|u| u.ends_with(".service")) {
        sys.run("systemctl", &["daemon-reload"]).map_err(Fail::no)?;
        sys.run("systemctl", &["restart", service(cfg)])
            .map_err(Fail::no)?;
    }
    if let Some(plist) = units.iter().find(|u| u.ends_with(".plist")) {
        let plist = format!("/{plist}");
        let _ = sys.run("launchctl", &["bootout", "system/dev.k5net.daemon"]);
        sys.run("launchctl", &["bootstrap", "system", &plist])
            .map_err(Fail::no)?;
    }
    log(
        layout,
        &format!(
            "adopted {old} in {}; restarted through current",
            dir.display()
        ),
    );
    let listed = if units.is_empty() {
        "none found".to_string()
    } else {
        units.join(", ")
    };
    // Judged as an upgrade is; there is no other version to go back to (the same program).
    match await_health(sys, cfg, conf, &before, Duration::from_secs(2)) {
        Ok(()) => {
            log(layout, "adopted: healthy, started through current");
            let _ = writeln!(
                out,
                "adopted: version {old} copied to {}, `current` names it, /usr/local/bin/k5net is \
                 a link to it; the units start current/k5net ({listed}), and the daemon, \
                 restarted through it, is healthy",
                dir.display()
            );
            Ok(())
        }
        Err(why) => {
            log(
                layout,
                &format!("ALARM: adopted, and not healthy after the restart: {why}"),
            );
            Err(Fail::no(format!(
                "ALARM: adopted and restarted through current, and not healthy: {why}. There is \
                 no version to go back to (the same program runs): check `k5net doctor`, \
                 `k5net status` and the service's log ({})",
                service(cfg)
            )))
        }
    }
}

/// Waits for the daemon to be healthy against `before`, looking every `every`, up to its
/// role's limit: Ok, or what did not hold.
fn await_health(
    sys: &dyn System,
    cfg: &Config,
    conf: &Path,
    before: &Facts,
    every: Duration,
) -> Result<(), String> {
    let mut w = Watcher::new(role(cfg), before.clone(), Some("adopt".into()));
    let unit = service(cfg);
    let base = restarts(sys, unit);
    let started = sys.now();
    loop {
        sys.sleep(every);
        let look = Look {
            secs: sys.now().saturating_sub(started),
            restarts: restarts(sys, unit).saturating_sub(base),
            facts: sys.look(cfg, conf),
        };
        match w.step(&look) {
            Action::Wait => {}
            Action::Commit => return Ok(()),
            Action::Done(
                Outcome::NotRolledBack(why)
                | Outcome::RollbackFailed(why)
                | Outcome::RolledBack(why),
            ) => {
                return Err(why.trim_end_matches("; and adopt").to_string());
            }
            Action::Done(Outcome::Committed) => return Ok(()),
            Action::RollBack(why) => return Err(why),
        }
    }
}

/// Whether this machine is on a test network, by its own verified roster (the daemon's
/// `state` file): every approval key of it a token key file's. A machine that joined by
/// invite has no test-network mark (only machines started from entry 0 get one), and is
/// as much on a test network. No roster yet: not a test network.
fn on_test_network<P: k5p_crypto::Provider>(p: &P, cfg: &Config) -> Result<bool, Fail> {
    if fs::symlink_metadata(cfg.state_dir.join("state")).is_err() {
        return Ok(false);
    }
    let machine = super::own_machine(p, cfg)?;
    Ok(super::network::is_test_network(machine.log().state()))
}

#[allow(clippy::too_many_arguments)]
fn upgrade_to<P: k5p_crypto::Provider>(
    p: &P,
    sys: &dyn System,
    layout: &Layout,
    cfg: &Config,
    conf: &Path,
    tar: &Path,
    o: &Opts,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    if layout.lib().join(PENDING).exists() {
        return Err(Fail::no(
            "an upgrade is being judged by its watcher (`k5net upgrade --status`): nothing was done",
        ));
    }
    let lock = install::lock(layout).map_err(Fail::no)?;
    install::check_tree(layout).map_err(Fail::no)?;
    let current = current_version(layout).map_err(Fail::no)?;
    let previous_dir = fs::read_link(layout.current())
        .map_err(|e| Fail::no(format!("{}: {e}", layout.current().display())))?;
    let test_network = on_test_network(p, cfg)?;
    let keys = release::trusted_or_why(
        p,
        test_network,
        "this machine's roster is not a test network's (its approval keys are not all token \
         key files', or it has no roster yet)",
    )
    .map_err(Fail::no)?;
    let staged = install::stage(p, layout, tar, &keys).map_err(Fail::no)?;
    if cfg!(target_os = "macos")
        && let Err(why) = mac_checks(sys, &staged.package, team())
    {
        let _ = fs::remove_dir_all(&staged.dir);
        return Err(Fail::no(format!("{why}. Nothing was done")));
    }
    // The files on disk are of the formats the running version writes.
    let on_disk: Vec<(String, u8)> = release::own_formats()
        .into_iter()
        .map(|f| (f.name, f.writes))
        .collect();
    let judged = release::judge(
        current,
        &staged.manifest,
        staged.kind,
        test_network,
        &on_disk,
    )
    .map_err(|why| {
        let _ = fs::remove_dir_all(&staged.dir);
        Fail::no(why)
    })?;
    let version = staged.manifest.version;
    let fail = |why: String| {
        let _ = fs::remove_dir_all(&staged.dir);
        Fail::no(why)
    };
    match o.one("confirm")? {
        Some(v) if v == version.to_string() => {}
        _ => {
            let _ = fs::remove_dir_all(&staged.dir);
            let _ = writeln!(
                out,
                "the package is version {version} (from {current}), signed by the {} key{}. To \
                 upgrade: the same command with --confirm {version}{}",
                if staged.kind == release::KeyKind::Test {
                    "TEST"
                } else {
                    "release"
                },
                if judged.no_rollback {
                    "; it is marked NO AUTOMATIC ROLLBACK past it: a version before it can't read what it writes"
                } else {
                    ""
                },
                if judged.no_rollback {
                    " --confirm-no-rollback"
                } else {
                    ""
                }
            );
            return Ok(());
        }
    }
    if judged.no_rollback && !o.has("confirm-no-rollback") {
        return Err(fail(format!(
            "version {version} is marked no automatic rollback past it: add --confirm-no-rollback. \
             Nothing was done"
        )));
    }
    let before = sys.look(cfg, conf).ok_or_else(|| {
        fail("the daemon does not answer on its control socket: nothing to judge the new version against. Nothing was done".into())
    })?;
    let mut node = Vec::new();
    let _ = k5net_ctl::cli::run(
        &[
            "--socket".into(),
            cfg.socket.display().to_string(),
            "node-status".into(),
        ],
        &mut node,
        &mut Vec::new(),
    );
    signer_refusals(cfg, &String::from_utf8_lossy(&node)).inspect_err(|_| {
        let _ = fs::remove_dir_all(&staged.dir);
    })?;
    let new_dir = install::install(layout, staged).map_err(Fail::no)?;
    install::switch(layout, &new_dir).map_err(Fail::no)?;
    let no_rollback = judged
        .no_rollback
        .then(|| format!("version {version} is marked no automatic rollback past it"));
    let pending = format!(
        "config {}\nnew {}\nprevious {}\n{}baseline\n{}",
        conf.display(),
        new_dir.display(),
        previous_dir.display(),
        no_rollback.map_or(String::new(), |r| format!("no-rollback {r}\n")),
        before.encode()
    );
    let pending_path = layout.lib().join(PENDING);
    fs::write(&pending_path, pending)
        .map_err(|e| Fail::no(format!("{}: {e}", pending_path.display())))?;
    log(
        layout,
        &format!("upgrade {current} to {version}: switched; the watcher judges it"),
    );
    drop(lock);
    // The watcher runs from the version that ran before the switch, outside the service.
    let watcher = previous_dir.join("k5net").display().to_string();
    let conf_s = conf.display().to_string();
    let started = if cfg!(target_os = "macos") {
        sys.run(
            "launchctl",
            &[
                "submit",
                "-l",
                "dev.k5net.upgrade-watch",
                "--",
                &watcher,
                "upgrade",
                "--watch",
                "--config",
                &conf_s,
            ],
        )
    } else {
        sys.run(
            "systemd-run",
            &[
                "--unit=k5net-upgrade-watch",
                "--collect",
                "--quiet",
                "-p",
                "NoNewPrivileges=yes",
                "-p",
                "ProtectHome=yes",
                "-p",
                "PrivateTmp=yes",
                "-p",
                "ProtectSystem=strict",
                "-p",
                "ReadWritePaths=/usr/local/lib/k5net /var/log/k5net",
                &watcher,
                "upgrade",
                "--watch",
                "--config",
                &conf_s,
            ],
        )
    };
    if let Err(why) = started {
        // No watcher: back at once, as it would have done.
        let _ = install::switch_back(layout);
        let _ = fs::remove_file(&pending_path);
        log(
            layout,
            &format!("upgrade to {version}: the watcher did not start ({why}); switched back"),
        );
        return Err(Fail::no(format!(
            "the watcher did not start ({why}): switched back. Nothing changed"
        )));
    }
    let _ = writeln!(
        out,
        "version {version} installed and switched to; the watcher restarts the service and judges \
         it (up to {} s), and rolls back by itself if it is not healthy: `k5net upgrade --status`",
        upgrade::limit(role(cfg))
    );
    Ok(())
}

/// The watcher: the pending upgrade judged against its baseline, committed or rolled back.
fn watch(
    sys: &dyn System,
    layout: &Layout,
    cfg: &Config,
    conf: &Path,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let _lock = (0..50)
        .find_map(|_| {
            install::lock(layout).ok().or_else(|| {
                sys.sleep(Duration::from_millis(200));
                None
            })
        })
        .ok_or_else(|| Fail::no("the upgrade's lock is not let go"))?;
    let pending_path = layout.lib().join(PENDING);
    let text = fs::read_to_string(&pending_path).map_err(|e| {
        Fail::no(format!(
            "{}: {e}: no upgrade is pending",
            pending_path.display()
        ))
    })?;
    let (head, base) = text
        .split_once("baseline\n")
        .ok_or_else(|| Fail::no("upgrade.pending: no baseline"))?;
    let before = Facts::decode(base).map_err(Fail::no)?;
    let field = |k: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")).map(str::to_string))
    };
    let previous = field("previous").map(PathBuf::from);
    let mut no_rollback = field("no-rollback");
    if no_rollback.is_none()
        && let Some(prev) = &previous
        && let Ok(t) = fs::read_to_string(prev.join(release::MANIFEST))
        && let Ok(m) = release::Manifest::decode(&t)
    {
        let on_disk: Vec<(String, u8)> = release::own_formats()
            .into_iter()
            .map(|f| (f.name, f.writes))
            .collect();
        no_rollback = release::rollback_reads(&m.formats, &on_disk).err();
    }
    let unit = service(cfg);
    let mut w = Watcher::new(role(cfg), before, no_rollback);
    restart(sys, unit).map_err(Fail::no)?;
    let mut started = sys.now();
    let mut base_restarts = restarts(sys, unit);
    let outcome = loop {
        sys.sleep(Duration::from_secs(2));
        let look = Look {
            secs: sys.now().saturating_sub(started),
            restarts: restarts(sys, unit).saturating_sub(base_restarts),
            facts: sys.look(cfg, conf),
        };
        match w.step(&look) {
            Action::Wait => {}
            Action::Commit => break Outcome::Committed,
            Action::RollBack(why) => {
                log(layout, &format!("rolling back: {why}"));
                install::switch_back(layout).map_err(Fail::no)?;
                restart(sys, unit).map_err(Fail::no)?;
                started = sys.now();
                base_restarts = restarts(sys, unit);
            }
            Action::Done(o) => break o,
        }
    };
    let said = match &outcome {
        Outcome::Committed => "committed: the new version is healthy".to_string(),
        Outcome::RolledBack(why) => format!("rolled back, healthy again: {why}"),
        Outcome::NotRolledBack(why) => format!("NOT rolled back, a person decides: {why}"),
        Outcome::RollbackFailed(why) => format!("rollback FAILED, the watcher stopped: {why}"),
    };
    log(layout, &said);
    let _ = fs::remove_file(&pending_path);
    let _ = writeln!(out, "{said}");
    if cfg!(target_os = "macos") {
        let _ = sys.run("launchctl", &["remove", "dev.k5net.upgrade-watch"]);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
