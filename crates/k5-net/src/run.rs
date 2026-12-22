//! The `k5net` program: `k5net run` is the daemon (what the service units start), and
//! every other command goes to the running daemon over its control socket, as
//! `k5net-ctl` does.
//!
//! ```text
//! k5net run [--config PATH] [--down] [--user NAME]
//!                                       the daemon (root); PATH defaults to /etc/k5net/k5net.conf;
//!                                       on macOS `--user` splits it (`privileges::split`)
//! k5net key [--config PATH] [--signer] makes this machine's keys if there are none (root):
//!                                      the device key (and with --signer the signer's),
//!                                      then the key file; prints their public halves
//! k5net key --signer --sealed [--config PATH]
//!                                      the signer key alone, sealed straight into its
//!                                      credential (`signer-key sealed`; root, a TPM)
//! k5net version
//! k5net hosts-apply [--config PATH] [--block FILE]
//!                                      (root; the k5net-hosts oneshot, Linux) the daemon's
//!                                      names block file read as untrusted, judged, and put
//!                                      in /etc/hosts (`crate::names::apply_block_file`); on
//!                                      macOS `--block` goes through the root helper's own
//!                                      Hosts request handling (helper-test-macos.sh)
//! k5net hosts-remove [--hosts PATH]   (root; k5net-remove) the names block taken out of
//!                                      /etc/hosts, every other byte kept
//! k5net network|add|approve ...        the test network's tools (`crate::tools`): making
//!                                      a network, the issuer's tool, the key-file approver
//! k5net <command> ...                  up, down, status, ping, doctor, trace (see k5net-ctl)
//! ```
//!
//! **The daemon's life:** the configuration is read and checked (any error stops it, with
//! the line); it must be root, unless the configuration says `tunnel off` (the signer's
//! machine only: no interface, so nothing it does needs root, and it may run as a user of
//! its own); it narrows its privileges (`privileges`) before it starts
//! any thread; `SIGTERM` and `SIGINT` are turned into bytes on a pipe; the key is loaded,
//! or made on this machine the first time (`keyfile`: 0600, never in argv, the
//! environment or a log), with the `peer_id` of the machine's device key when it has one,
//! and then the control plane (`k5-node`) runs; the control socket is made (root's alone),
//! and the app's socket (`appsock`, the console user's; if it can't be made the
//! daemon says why and runs without it); the metrics endpoint
//! starts if the configuration turns it on (localhost only); the tunnel comes up unless
//! `--down` (a failure is logged and the daemon stays, down, so that `k5net doctor` can
//! say why); then it serves the socket until a signal, takes the tunnel down, checks it
//! gone, removes the socket and exits 0 (1 if something was left).
//!
//! Exit codes: 0 a clean stop; 1 a failure while running, or something left after
//! `down`; 2 a configuration or usage error.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use k5net_io::process::{SIGHUP, SIGINT, SIGTERM, Signals};

use crate::appsock::{self, UserAccess};
use crate::config::{self, Config};
use crate::control::{self, Access};
use crate::daemon::{Daemon, Device, Kernel, NoTunnel};
use crate::http::MetricsServer;
use crate::metrics::{Snapshot, render, render_down};
use crate::node::KeyKind;
use crate::node::run as node_run;
use crate::{Peer, hex, keyfile, log, privileges};

/// The configuration file by default.
pub const DEFAULT_CONFIG: &str = "/etc/k5net/k5net.conf";

const USAGE: &str = "usage: k5net run [--config PATH] [--down] [--user NAME] | k5net key [--config PATH] [--signer [--sealed] [--next | --promote-next | --check] | --device --next] | k5net version | k5net hosts-apply [--config PATH] | k5net hosts-remove | k5net network|add|approve ... (the test network's tools) | k5net <command> (see `k5net help`)";

/// The program: returns its exit code.
pub fn main(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("run") => daemon_main(&args[1..]),
        Some("key") => key_main(&args[1..]),
        Some("hosts-apply") => hosts_apply_main(&args[1..]),
        Some("hosts-remove") => hosts_remove_main(&args[1..]),
        // Hidden: one Enclave operation as the user who ran sudo (tools::approver).
        Some(crate::tools::approver::HELPER_COMMAND) => crate::tools::approver::helper_main(),
        Some("version" | "--version") => {
            // One line, its second word the version (the run sheet's `cut -d" " -f2`).
            println!(
                "k5net {} ({})",
                crate::release::own_version(),
                crate::release::keys_said(&k5p_crypto::Selected::at_start_up().provider)
            );
            0
        }
        Some("release") => {
            crate::release::main(&args[1..], &mut std::io::stdout(), &mut std::io::stderr())
        }
        _ => match crate::tools::main(args, &mut std::io::stdout(), &mut std::io::stderr()) {
            Some(code) => code,
            None => k5net_ctl::cli::run(args, &mut std::io::stdout(), &mut std::io::stderr()),
        },
    }
}

/// `k5net hosts-apply [--config PATH]` (the `k5net-hosts` oneshot, Linux; root): the
/// daemon's names block file (the configuration's `names block:<path>`, by default
/// `/run/k5net/hosts.block`) read as untrusted (a file and folder of root's that no
/// other user can write), judged against the configuration's mesh, and put in
/// `/etc/hosts` between k5net's markers, every other byte kept. No block file: nothing
/// to do. Exit 0 done (or nothing to do), 1 refused or failed (the reason on standard
/// error), 2 a usage error.
fn hosts_apply_main(args: &[String]) -> i32 {
    let (mut config, mut given) = (PathBuf::from(DEFAULT_CONFIG), None::<PathBuf>);
    let mut i = 0;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--config", Some(p)) => config = PathBuf::from(p),
            ("--block", Some(p)) => given = Some(PathBuf::from(p)),
            _ => {
                eprintln!("usage: k5net hosts-apply [--config PATH] [--block PATH]");
                return 2;
            }
        }
        i += 2;
    }
    let cfg = match read_config(&config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("k5net hosts-apply: {e}");
            return 1;
        }
    };
    // macOS, `--block`: the block given to the root helper's own request handling (the
    // `Hosts` request, its judge, `/etc/hosts` and the name cache), in this root process
    // with no loop: the Mac's root test (helper-test-macos.sh), as a recorded check.
    #[cfg(target_os = "macos")]
    if let Some(block) = &given {
        return hosts_through_helper(block, &cfg.mesh);
    }
    let block = match (given, cfg.names.clone()) {
        (Some(p), _) => p,
        (None, Some(config::Names::Block(p))) => p,
        (None, None) => PathBuf::from(config::NAMES_BLOCK),
        (None, Some(other)) => {
            eprintln!(
                "k5net hosts-apply: the configuration's names is {other:?}, not a block file: \
                 nothing to do"
            );
            return 0;
        }
    };
    if std::fs::symlink_metadata(&block).is_err() {
        eprintln!(
            "k5net hosts-apply: {}: none yet: nothing to do",
            block.display()
        );
        return 0;
    }
    match crate::names::apply_block_file(
        &block,
        0,
        std::path::Path::new(config::SYSTEM_HOSTS),
        &cfg.mesh,
    ) {
        Ok(changed) => {
            eprintln!(
                "k5net hosts-apply: {} {}",
                config::SYSTEM_HOSTS,
                if changed {
                    "written"
                } else {
                    "held the block already"
                }
            );
            0
        }
        Err(why) => {
            eprintln!("k5net hosts-apply: {why}");
            1
        }
    }
}

/// `k5net hosts-apply --block FILE` on macOS: FILE's block sent through the root
/// helper's `handle` (decoded, judged, then `Os::hosts`: `/etc/hosts` and the cache
/// flush), as the loop's `Hosts` request is.
#[cfg(target_os = "macos")]
fn hosts_through_helper(block: &std::path::Path, mesh: &[k5net_io::route::Prefix]) -> i32 {
    let f = match std::fs::File::open(block) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("k5net hosts-apply: {}: {e}", block.display());
            return 1;
        }
    };
    let len = match f.metadata().map(|m| u32::try_from(m.len())) {
        Ok(Ok(n)) => n,
        _ => {
            eprintln!("k5net hosts-apply: {}: no length", block.display());
            return 1;
        }
    };
    let frame = crate::helper::Request::Hosts { len }.encode();
    let (answer, _) = crate::helper::handle(
        mesh,
        &mut Vec::new(),
        &mut crate::helper::Os,
        &frame,
        Some(std::os::fd::OwnedFd::from(f)),
    );
    match answer {
        crate::helper::Answer::Done => {
            eprintln!("k5net hosts-apply: the helper's Hosts request: done");
            0
        }
        other => {
            eprintln!("k5net hosts-apply: the helper's Hosts request: {other:?}");
            1
        }
    }
}

/// `k5net hosts-remove` (k5net-remove; root): the names block and its markers taken out
/// of `/etc/hosts`, every other byte kept, by the same atomic write.
fn hosts_remove_main(args: &[String]) -> i32 {
    // `--hosts PATH`: another file (k5net-remove's tests, under their stand-in root).
    let hosts = match args {
        [] => PathBuf::from(config::SYSTEM_HOSTS),
        [flag, p] if flag == "--hosts" => PathBuf::from(p),
        _ => {
            eprintln!("usage: k5net hosts-remove [--hosts PATH]");
            return 2;
        }
    };
    let shown = hosts.display().to_string();
    match crate::names::apply_remove(&hosts, &mut || {}) {
        Ok(changed) => {
            // macOS: the name cache forgets the names at once.
            #[cfg(target_os = "macos")]
            if changed {
                crate::helper::flush_name_cache();
            }
            eprintln!(
                "k5net hosts-remove: {shown} {}",
                if changed {
                    "written without k5net's block"
                } else {
                    "had no k5net block"
                }
            );
            0
        }
        Err(why) => {
            eprintln!("k5net hosts-remove: {why}");
            1
        }
    }
}

/// Reads and checks a configuration file (at most `config::MAX_FILE` bytes).
pub fn read_config(path: &std::path::Path) -> Result<Config, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut b = Vec::new();
    f.take(config::MAX_FILE as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    config::parse_bytes(&b).map_err(|e| format!("{}: {e}", path.display()))
}

/// The static peers the configuration names (development builds only), or none.
pub fn read_peers(cfg: &Config) -> Result<Vec<Peer>, String> {
    let Some(path) = &cfg.static_peers else {
        return Ok(Vec::new());
    };
    #[cfg(feature = "dev-static-peers")]
    {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        crate::static_peers::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }
    #[cfg(not(feature = "dev-static-peers"))]
    {
        Err(format!(
            "{}: a static peer file in a build without dev-static-peers",
            path.display()
        ))
    }
}

/// The metrics endpoint for a daemon's live view.
pub fn metrics_server(
    addr: std::net::SocketAddr,
    shared: Arc<Mutex<Option<crate::daemon::Live>>>,
) -> std::io::Result<MetricsServer> {
    MetricsServer::bind(addr, move || {
        let live = shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match live {
            Some(l) => render(&Snapshot::read(&l.observer, &l.lane_snaps(), l.now_ms())),
            None => render_down(),
        }
    })
}

/// `k5net key --signer --check`: the signer key opened wherever this host keeps it (its
/// credential when sealed, else `keys/signer-key`), and only its public half's
/// fingerprint printed, compared with the active signer key of this machine's roster
/// (re-root part 2's recorded check after `--promote-next`). The key itself is never
/// printed. Exit 0 when it is the active key, 1 when not or when it won't open.
fn check_signer_key<P: k5p_crypto::Provider>(p: &P, cfg: &Config, signer: bool) -> i32 {
    if !signer {
        eprintln!("k5net: `--check` is for the signer key: `k5net key --signer --check`");
        return 2;
    }
    let public = match crate::sealed::signer_key(cfg).and_then(|k| crate::sealed::public_of(p, &k))
    {
        Ok(public) => public,
        Err(why) => {
            eprintln!("k5net: the signer key: {why}");
            return 1;
        }
    };
    let key = k5control::state::HybridPublic {
        ed: public[..32].try_into().expect("32"),
        mldsa: Box::new(public[32..].try_into().expect("1952")),
    };
    let fp = crate::tools::hybrid_fp(p, &key);
    let machine = match crate::tools::own_machine(p, cfg) {
        Ok(m) => m,
        Err(f) => {
            eprintln!("k5net: {}", f.msg);
            return 1;
        }
    };
    let active = &machine.log().state().signer;
    if &key == active {
        println!(
            "signer key {fp}: it opens, and it is the active signer key of this machine's \
             roster"
        );
        0
    } else {
        println!(
            "signer key {fp}: it opens, and it is NOT the active signer key of this machine's \
             roster ({})",
            crate::tools::hybrid_fp(p, active)
        );
        1
    }
}

/// `k5net key --signer --sealed --promote-next` (re-root part 2, after the retiring
/// re-root is applied): the brand-new key's credential (`signer-key-next`) opened, judged
/// to be the active signer key of this machine's roster, sealed again as the signer's
/// credential (`signer-key`) under a new name beside it and opened back, then the old
/// credential overwritten and removed, the new one renamed into its place, and the next
/// credential removed. The key passes through memory alone (`systemd-creds` on its
/// standard input and output). The signer's service is restarted afterwards.
fn promote_next_signer_key<P: k5p_crypto::Provider>(
    p: &P,
    cfg: &Config,
    signer: bool,
    sealed: bool,
) -> i32 {
    if !(signer && sealed) {
        eprintln!(
            "k5net: `--promote-next` is for a sealed signer key: `k5net key --signer --sealed --promote-next`"
        );
        return 2;
    }
    let dir = cfg
        .signer_credential
        .parent()
        .unwrap_or(std::path::Path::new("/"))
        .to_path_buf();
    let next_cred = dir.join(format!("{}.cred", node_run::NEXT_SIGNER_KEY));
    let fail = |why: String| {
        eprintln!("k5net: {why}. Nothing was changed");
        1
    };
    let bytes = match crate::sealed::open_named(
        &next_cred,
        node_run::NEXT_SIGNER_KEY,
        node_run::KEY_FILE_LEN,
    ) {
        Ok(b) => b,
        Err(why) => return fail(why),
    };
    if bytes.len() != node_run::KEY_FILE_LEN || bytes[0] != node_run::KEY_FILE_VERSION {
        return fail(format!("{}: not a signer key", next_cred.display()));
    }
    let key = crate::node::SigningKey::new(k5p_crypto::Zeroizing::new(bytes[1..].to_vec()));
    let public = match crate::sealed::public_of(p, &key) {
        Ok(public) => public,
        Err(why) => return fail(why),
    };
    let machine = match crate::tools::own_machine(p, cfg) {
        Ok(m) => m,
        Err(f) => return fail(f.msg),
    };
    let active = &machine.log().state().signer;
    if public[..32] != active.ed[..] || public[32..] != active.mldsa[..] {
        return fail(
            "the brand-new key is not the active signer key of this machine's roster yet: wait \
             for the retiring re-root's hold to end (its daemon applies it)"
                .to_string(),
        );
    }
    let staged = dir.join("signer-key.cred.new");
    if let Err(why) =
        crate::sealed::encrypt_named(&bytes, &staged, crate::sealed::credential_name())
    {
        return fail(why);
    }
    match crate::sealed::open_named(
        &staged,
        crate::sealed::credential_name(),
        node_run::KEY_FILE_LEN,
    ) {
        Ok(back) if back[..] == bytes[..] => {}
        _ => {
            let _ = std::fs::remove_file(&staged);
            return fail(format!(
                "{} does not open to the brand-new key",
                staged.display()
            ));
        }
    }
    drop(bytes);
    let old = &cfg.signer_credential;
    let len = std::fs::metadata(old).map(|m| m.len()).unwrap_or(0);
    let done = std::fs::write(old, vec![0u8; len as usize])
        .and_then(|()| std::fs::rename(&staged, old))
        .and_then(|()| std::fs::remove_file(&next_cred));
    if let Err(e) = done {
        eprintln!("k5net: {}: {e}", old.display());
        return 1;
    }
    println!(
        "the brand-new signer key is the signer's credential now ({}); the moved key's \
         credential is overwritten and gone. Restart the signer: sudo systemctl restart \
         k5net-signer",
        old.display()
    );
    0
}

/// `k5net key --signer [--sealed] --next` (re-root part 2, the retiring re-root): a
/// brand-new signer key made on this host beside the one it signs with now, kept as that
/// one is (sealed as the credential `signer-key-next`, or the file `keys/signer-key-next`),
/// and its public half written to `<state-dir>/signer-next.public` (`signer <hex>`) for
/// the plan's `signer new` line. The daemon signs with it once the re-root that makes it
/// active is applied, and the old key goes then.
fn next_signer_key<P: k5p_crypto::Provider>(
    p: &P,
    cfg: &Config,
    signer: bool,
    sealed: bool,
) -> i32 {
    if !signer {
        eprintln!("k5net: `--next` is for the signer key: `k5net key --signer [--sealed] --next`");
        return 2;
    }
    let public = if sealed {
        let out = cfg
            .signer_credential
            .parent()
            .unwrap_or(std::path::Path::new("/"))
            .join(format!("{}.cred", node_run::NEXT_SIGNER_KEY));
        match crate::sealed::seal_new_signer_key_named(p, &out, node_run::NEXT_SIGNER_KEY) {
            Ok(public) => {
                println!("sealed into {}", out.display());
                public
            }
            Err(why) => {
                eprintln!("k5net: {why}");
                return 1;
            }
        }
    } else {
        let keys = cfg.state_dir.join("keys");
        if let Err(e) = node_run::make_signing_key_named(&keys, node_run::NEXT_SIGNER_KEY) {
            eprintln!(
                "k5net: making {} in {}: {e} (one at a time: a next key that is there is never replaced)",
                node_run::NEXT_SIGNER_KEY,
                keys.display()
            );
            return 1;
        }
        match node_run::read_key_named(
            &keys,
            node_run::NEXT_SIGNER_KEY,
            &[0o600],
            "a key file is mode 0600",
        )
        .map_err(|e| e.to_string())
        .and_then(|k| crate::sealed::public_of(p, &k))
        {
            Ok(public) => public,
            Err(e) => {
                eprintln!("k5net: the next signer key: {e}");
                return 1;
            }
        }
    };
    let file = cfg.state_dir.join("signer-next.public");
    let line = format!("signer {}\n", hex::encode(&public));
    if let Err(f) = crate::tools::write_new(&file, line.as_bytes(), 0o644) {
        eprintln!("k5net: {}", f.msg);
        return 1;
    }
    println!("signer next public={}", hex::encode(&public));
    println!(
        "written to {}: the plan's `signer new {}` line (the retiring re-root)",
        file.display(),
        file.display()
    );
    0
}

/// The exit status of a daemon that has made its next device key its own and starts again
/// as that machine (control §3.4, change `0x04`): the units restart it as a clean exit.
pub const RESTART_STATUS: i32 = 75;

/// At a start: if the key file names a `peer_id` that is not the device key's and is the
/// next device key's, the replacement's promotion the last run began is finished (the
/// next key renamed over the device key), and that `peer_id` is this machine's.
fn finish_device_promotion(
    state_dir: &std::path::Path,
    keys: &std::path::Path,
    me: [u8; 16],
) -> [u8; 16] {
    let Ok(file) = keyfile::load(&keyfile::path(state_dir)) else {
        return me;
    };
    if file.peer_id == me {
        return me;
    }
    let p = k5p_crypto::Selected::at_start_up().provider;
    let next = crate::tools::rekey::next_device_public(&p, keys)
        .ok()
        .map(|k| k5control::state::peer_id(&p, &k));
    if next != Some(file.peer_id) {
        return me;
    }
    match node_run::promote_next_device_key(keys) {
        Ok(()) => {
            log::info(
                "device-key-promoted",
                &[("peer_id", &hex::encode(&file.peer_id))],
            );
            file.peer_id
        }
        Err(e) => {
            log::warn("device-key-unpromoted", &[("why", &e.to_string())]);
            me
        }
    }
}

/// `k5net key --device --next` (control §3.4, change `0x04`): a new device key made here
/// beside the one in use (`keys/device-key-next`, the same form: never copied, never
/// replaced), and the `peer_id` it gives and its fingerprint printed. The machine goes on
/// with its current key; `k5net rekey request` then writes the change for the approvers,
/// and the daemon moves to the new key when the entry is applied.
fn next_device_key<P: k5p_crypto::Provider>(p: &P, cfg: &Config) -> i32 {
    let keys = cfg.state_dir.join("keys");
    if let Err(e) = node_run::make_signing_key_named(&keys, node_run::NEXT_DEVICE_KEY) {
        eprintln!(
            "k5net: making {} in {}: {e} (one at a time: a next device key that is there is never replaced)",
            node_run::NEXT_DEVICE_KEY,
            keys.display()
        );
        return 1;
    }
    match crate::tools::rekey::next_device_public(p, &keys) {
        Ok(public) => {
            println!(
                "device next peer_id={} fingerprint={}",
                hex::encode(&k5control::state::peer_id(p, &public)),
                crate::tools::hybrid_fp(p, &public)
            );
            println!(
                "write down that fingerprint here: each approver compares it with the one on the approver's screen"
            );
            println!(
                "then: restart the daemon, which reads the next key only when it starts (`sudo systemctl restart k5net`, or `sudo launchctl kickstart -k system/dev.k5net.daemon` on a Mac); `k5net status` shows it; then `sudo k5net rekey request` writes the change for the approvers"
            );
            0
        }
        Err(e) => {
            eprintln!("k5net: the next device key: {e}");
            1
        }
    }
}

/// `k5net key`: the machine's keys, each made here if there is none (interface v2.5: from
/// the system's generator, mode 0600, never copied), and their public halves printed.
/// Nothing secret is printed.
///
/// - **With no static peers** (a machine with a control plane): the device key
///   (`keys/device-key`, the version byte and the 32-byte seed) first, then the key file
///   with the `peer_id` that device key gives. Printed: `device peer_id=…` and the
///   static-peer line.
/// - **With static peers** (development): the key file only, with a random `peer_id`, as
///   before; no device key, so the daemon runs no control plane.
/// - **`--signer`:** the signer's key (`keys/signer-key`, the same form) is made too, on
///   the signer's machine, and its public half printed (`signer public=…`, Ed25519's 32
///   bytes then ML-DSA-65's 1,952, control §1) for the network's first entry.
/// - **`--signer --sealed`** (`signer-key sealed`, as root, where the host has a TPM): the
///   signer key alone, made in memory and sealed straight into the configuration's
///   `signer-credential` by `systemd-creds encrypt` on its standard input, then opened and
///   checked against the public half printed (`crate::sealed`). No file ever holds it in
///   the clear. The device key and the key file are T2's, made as the signer's user
///   without `--signer`.
fn key_main(args: &[String]) -> i32 {
    let mut config = PathBuf::from(DEFAULT_CONFIG);
    let mut signer = false;
    let mut device = false;
    let mut sealed = false;
    let mut next = false;
    let mut promote = false;
    let mut check = false;
    let mut i = 0;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--config", Some(p)) => {
                config = PathBuf::from(p);
                i += 1;
            }
            ("--signer", _) => signer = true,
            ("--device", _) => device = true,
            ("--sealed", _) => sealed = true,
            ("--next", _) => next = true,
            ("--promote-next", _) => promote = true,
            ("--check", _) => check = true,
            _ => {
                eprintln!("k5net: {USAGE}");
                return 2;
            }
        }
        i += 1;
    }
    let cfg = match read_config(&config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("k5net: {e}");
            return 2;
        }
    };
    let p = k5p_crypto::Selected::at_start_up().provider;
    if device {
        if !next || signer || sealed || promote || check {
            eprintln!("k5net: `--device` goes with `--next` alone: `k5net key --device --next`");
            return 2;
        }
        return next_device_key(&p, &cfg);
    }
    if sealed && !signer {
        eprintln!("k5net: `--sealed` is for the signer key: `k5net key --signer --sealed`");
        return 2;
    }
    if sealed != (signer && cfg.signer_key_sealed) {
        eprintln!(
            "{}",
            if sealed {
                "k5net: `--sealed` needs `signer-key sealed` in the configuration"
            } else {
                "k5net: `signer-key sealed`: the signer key is made with `k5net key --signer --sealed`, straight into its credential"
            }
        );
        return 1;
    }
    if check {
        return check_signer_key(&p, &cfg, signer);
    }
    if promote {
        return promote_next_signer_key(&p, &cfg, signer, sealed);
    }
    if next {
        return next_signer_key(&p, &cfg, signer, sealed);
    }
    if sealed {
        let plain = cfg
            .state_dir
            .join("keys")
            .join(node_run::key_name(KeyKind::Signer));
        if plain.symlink_metadata().is_ok() {
            eprintln!(
                "k5net: {} is there: a signer key in the clear is not sealed afterwards; no new one is made",
                plain.display()
            );
            return 1;
        }
        return match crate::sealed::seal_new_signer_key(&p, &cfg.signer_credential) {
            Ok(public) => {
                println!("signer public={}", hex::encode(&public));
                println!("sealed into {}", cfg.signer_credential.display());
                0
            }
            Err(why) => {
                eprintln!("k5net: {why}");
                1
            }
        };
    }
    let keys_dir = cfg.state_dir.join("keys");
    let mut kinds = Vec::new();
    if cfg.static_peers.is_none() {
        kinds.push(KeyKind::Device);
    }
    if signer {
        kinds.push(KeyKind::Signer);
    }
    for with in kinds {
        let name = node_run::key_name(with);
        if !keys_dir.join(name).exists()
            && let Err(e) = node_run::make_signing_key(&keys_dir, with)
        {
            eprintln!(
                "k5net: making {name} in {}: {e} (run as root)",
                keys_dir.display()
            );
            return 1;
        }
        // Read back by the daemon's own rules, so a file it would refuse is said now.
        match (with, node_run::signing_public(&p, &keys_dir, with)) {
            (KeyKind::Signer, Ok(public)) => println!("signer public={}", hex::encode(&public)),
            (KeyKind::Device, Ok(_)) => {}
            (_, Err(e)) => {
                eprintln!(
                    "k5net: the key in {}: {e} (a key file is mode 0600 and holds the version byte 1 and the 32-byte seed)",
                    keys_dir.display()
                );
                return 1;
            }
        }
    }
    let made = if cfg.static_peers.is_none() {
        match node_run::device_peer_id(&p, &keys_dir) {
            Ok(id) => {
                println!("device peer_id={}", hex::encode(&id));
                keyfile::load_or_create_as(&cfg.state_dir, id)
            }
            Err(e) => {
                eprintln!("k5net: the device key in {}: {e}", keys_dir.display());
                return 1;
            }
        }
    } else {
        keyfile::load_or_create(&cfg.state_dir)
    };
    match made {
        Ok(k) => {
            println!("{}", k.public_line(&p));
            0
        }
        Err(e) => {
            eprintln!(
                "k5net: the key in {}: {e} (run as root; the key file must be mode 0600)",
                cfg.state_dir.display()
            );
            1
        }
    }
}

/// `--user`: the macOS split (`privileges::split`), for a daemon with a tunnel only.
#[cfg(target_os = "macos")]
fn split(cfg: &Config, user: &str) -> std::io::Result<String> {
    if !cfg.tunnel {
        return Err(std::io::Error::other(
            "--user is for a daemon with a tunnel: with `tunnel off` start it as that user",
        ));
    }
    privileges::split(cfg, user)
}

/// `--user` elsewhere: refused (on Linux the daemon narrows its capabilities instead, and
/// a daemon with `tunnel off` is started as its user by its unit).
#[cfg(not(target_os = "macos"))]
fn split(_cfg: &Config, _user: &str) -> std::io::Result<String> {
    Err(std::io::Error::other(
        "--user is for macOS: on Linux the daemon keeps CAP_NET_ADMIN alone, and a signer \
         with `tunnel off` is started as its own user by its unit",
    ))
}

fn daemon_main(args: &[String]) -> i32 {
    // The test-only feature `dev-upgrade-broken`: a daemon that never comes up (the
    // broken version the bring-up test's upgrade stage rolls back from).
    if cfg!(feature = "dev-upgrade-broken") {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
    let mut config = PathBuf::from(DEFAULT_CONFIG);
    let mut start_down = false;
    let mut user: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => match args.get(i + 1) {
                Some(p) => {
                    config = PathBuf::from(p);
                    i += 1;
                }
                None => {
                    eprintln!("k5net: --config needs a path\n{USAGE}");
                    return 2;
                }
            },
            "--down" => start_down = true,
            "--user" => match args.get(i + 1) {
                Some(u) if !u.is_empty() => {
                    user = Some(u.clone());
                    i += 1;
                }
                _ => {
                    eprintln!("k5net: --user needs a user name\n{USAGE}");
                    return 2;
                }
            },
            other => {
                eprintln!("k5net: unknown argument `{other}`\n{USAGE}");
                return 2;
            }
        }
        i += 1;
    }
    let cfg = match read_config(&config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("k5net: {e}");
            return 2;
        }
    };
    log::set_level(cfg.log);
    if let Some(f) = &cfg.log_file
        && let Err(e) = log::to_file(f)
    {
        log::warn(
            "log-file",
            &[("path", &f.display()), ("why", &e.to_string())],
        );
        return 1;
    }
    if cfg.tunnel && k5net_io::process::euid() != 0 {
        log::warn(
            "not-root",
            &[(
                "what",
                &"k5net run must run as root: it opens a TUN or utun and sets routes",
            )],
        );
        return 1;
    }
    // Read as root, before root is given up: `doctor` (answered by the loop, which on
    // macOS runs as `_k5net`) can't read the approver directory itself.
    crate::tools::approver::note_backups_at_start();
    crate::tools::standby::note_standby_at_start();
    let narrowed = match user.as_deref() {
        None => privileges::drop_privileges(&cfg),
        Some(u) => split(&cfg, u),
    };
    let held = match narrowed {
        Ok(h) => h,
        Err(e) => {
            log::warn(
                "privileges",
                &[(
                    "why",
                    &format!("giving up what it does not need failed: {e}"),
                )],
            );
            return 1;
        }
    };
    log::info("privileges", &[("held", &held)]);
    let mut signals = match Signals::install(&[SIGTERM, SIGINT, SIGHUP]) {
        Ok(s) => s,
        Err(e) => {
            log::warn("signals", &[("why", &e.to_string())]);
            return 1;
        }
    };
    // A sealed signer key (`signer-key sealed`): systemd decrypted it into the service's
    // credentials directory; it is read from there alone, and the start stops if it is
    // not there or if its plaintext is still in the key directory.
    let cfg = {
        let mut c = cfg;
        let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
        match sealed_signer_dir(&c, credentials.as_deref()) {
            Ok(dir) => {
                if let Some(d) = &dir {
                    log::info("signer-key", &[("sealed", &d.display())]);
                }
                c.sealed_dir = dir;
            }
            Err(why) => {
                log::warn("signer-key", &[("why", &why)]);
                return 1;
            }
        }
        c
    };
    // A signer key kept as a file (no TPM): the file and its folders by the release review's
    // rules, or no start; and said once that it is not sealed.
    if cfg.role == config::Role::Signer && !cfg.signer_key_sealed {
        if let Err(why) = crate::sealed::check_plain_signer_key(&cfg, k5net_io::process::euid()) {
            log::warn("signer-key", &[("why", &why)]);
            return 1;
        }
        log::warn(
            "signer-key-not-sealed",
            &[(
                "why",
                &crate::sealed::unsealed_warning(crate::sealed::tpm_present()),
            )],
        );
    }
    // The control plane runs when the machine has its device key (`keys/device-key`,
    // 0600, the version byte and the 32-byte seed: interface v2.5, made by `k5net key`):
    // its `peer_id` is that key's, and the key file must carry the same. Without one, only
    // a development build with static peers runs, with no control plane.
    let keys_dir = cfg.state_dir.join("keys");
    let me = if keys_dir.join(node_run::key_name(KeyKind::Device)).exists() {
        let p = k5p_crypto::Selected::at_start_up().provider;
        match node_run::device_peer_id(&p, &keys_dir) {
            Ok(id) => Some(id),
            Err(e) => {
                log::warn(
                    "device-key",
                    &[
                        ("dir", &keys_dir.display()),
                        (
                            "why",
                            &format!(
                                "{e} (the device key file is root's, mode 0600, 33 bytes: the version byte 1 and the 32-byte seed)"
                            ),
                        ),
                    ],
                );
                return 1;
            }
        }
    } else if cfg.static_peers.is_some() {
        log::info(
            "control-plane",
            &[("off", &"no device key; static peers (development)")],
        );
        None
    } else {
        log::warn(
            "device-key",
            &[
                ("dir", &keys_dir.display()),
                (
                    "why",
                    &"no device key: the control plane needs this machine's device key (`k5net key` makes it)",
                ),
            ],
        );
        return 1;
    };
    // A device-key replacement the last run began and did not end (control §3.4): the key
    // file holds the new `peer_id` and `device-key-next` is the key it names. Finished here.
    let me = match me {
        Some(id) => Some(finish_device_promotion(&cfg.state_dir, &keys_dir, id)),
        None => None,
    };
    let existed = keyfile::path(&cfg.state_dir).exists();
    let made = match me {
        Some(id) => keyfile::load_or_create_as(&cfg.state_dir, id),
        None => keyfile::load_or_create(&cfg.state_dir),
    };
    let key = match made {
        Ok(k) => k,
        Err(e) => {
            log::warn(
                "key",
                &[(
                    "why",
                    &format!("{e}: the key file must be root's and mode 0600"),
                )],
            );
            return 1;
        }
    };
    log::info(
        if existed { "key-loaded" } else { "key-made" },
        &[
            ("peer_id", &hex::encode(&key.peer_id)),
            ("dir", &cfg.state_dir.display()),
        ],
    );
    let peers = match read_peers(&cfg) {
        Ok(p) => p,
        Err(e) => {
            log::warn("peers", &[("why", &e)]);
            return 2;
        }
    };
    if cfg.tunnel {
        build_and_serve(cfg, key, me, peers, Kernel, start_down, &mut signals)
    } else {
        log::info(
            "tunnel-off",
            &[(
                "what",
                &"no interface, address or route: the signer's machine (`tunnel off`)",
            )],
        );
        build_and_serve(
            cfg,
            key,
            me,
            peers,
            NoTunnel::default(),
            start_down,
            &mut signals,
        )
    }
}

/// The daemon made on `device`, then served until a signal: the rest of
/// [`daemon_main`] (module documentation).
fn build_and_serve<D: Device>(
    cfg: Config,
    key: crate::keyfile::NodeKey,
    me: Option<crate::node::PeerId>,
    peers: Vec<Peer>,
    device: D,
    start_down: bool,
    signals: &mut Signals,
) -> i32 {
    let socket = cfg.socket.clone();
    // With a log file of its own, the process id beside the control socket, for
    // newsyslog's `SIGHUP` after it rotated the file (`docs/logging.md`).
    let pid_file = cfg
        .log_file
        .as_ref()
        .and_then(|_| socket.parent().map(|d| d.join("k5net.pid")));
    let user_socket = cfg.user_socket.clone();
    let metrics = cfg.metrics;
    let daemon = match me {
        Some(id) => {
            match Daemon::with_control(cfg, key, id, peers, device, k5node::Node::new(), false) {
                Ok(d) => d,
                Err(e) => {
                    log::warn("control-plane", &[("why", &e.to_string())]);
                    return 1;
                }
            }
        }
        None => Daemon::new(cfg, key, peers, device),
    };
    let daemon = Arc::new(Mutex::new(daemon));
    let listener = match control::bind_socket(&socket) {
        Ok(l) => l,
        Err(e) => {
            log::warn(
                "control-socket",
                &[("path", &socket.display()), ("why", &e.to_string())],
            );
            return 1;
        }
    };
    log::info("control-socket", &[("path", &socket.display())]);
    if let Some(p) = &pid_file
        && let Err(e) = std::fs::write(p, format!("{}\n", std::process::id()))
    {
        log::warn(
            "pid-file",
            &[("path", &p.display()), ("why", &e.to_string())],
        );
        return 1;
    }
    let app_stop = Arc::new(AtomicBool::new(false));
    let app = user_socket.and_then(|path| match appsock::bind_user_socket(&path) {
        Ok(l) => {
            log::info("app-socket", &[("path", &path.display())]);
            let (d, st) = (Arc::clone(&daemon), Arc::clone(&app_stop));
            let spawned = std::thread::Builder::new()
                .name("k5net-app-socket".into())
                .spawn(move || {
                    if let Err(e) = appsock::serve_user(d, l, &path, UserAccess::system(), &st) {
                        log::warn("app-socket", &[("why", &e.to_string())]);
                    }
                });
            match spawned {
                Ok(t) => Some(t),
                Err(e) => {
                    log::warn("app-socket", &[("why", &e.to_string())]);
                    None
                }
            }
        }
        Err(e) => {
            log::warn(
                "app-socket",
                &[
                    ("path", &path.display()),
                    ("why", &e.to_string()),
                    ("doing", &"running without the app's socket"),
                ],
            );
            None
        }
    });
    let shared = daemon
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .shared();
    let _metrics = match metrics {
        Some(addr) => match metrics_server(addr, shared) {
            Ok(m) => {
                log::info("metrics", &[("addr", &m.addr())]);
                Some(m)
            }
            Err(e) => {
                log::warn("metrics", &[("addr", &addr), ("why", &e.to_string())]);
                return 1;
            }
        },
        None => None,
    };
    if !start_down {
        let r = daemon.lock().unwrap_or_else(PoisonError::into_inner).up();
        if let Err(e) = r {
            log::warn(
                "up-at-start",
                &[("why", &e), ("doing", &"staying down; see `k5net doctor`")],
            );
        }
    }
    let stop = AtomicBool::new(false);
    let served = control::serve(
        daemon,
        listener,
        &socket,
        Access::root(),
        Some(signals),
        &stop,
    );
    app_stop.store(true, Ordering::Relaxed);
    if let Some(t) = app {
        let _ = t.join();
    }
    if let Some(p) = &pid_file {
        let _ = std::fs::remove_file(p);
    }
    match served {
        Ok((_, Some(r))) if !r.left.is_empty() => 1,
        Ok(_) => {
            log::info("stopped", &[]);
            0
        }
        Err(e) => {
            log::warn("serve", &[("why", &e.to_string())]);
            1
        }
    }
}

/// Where the sealed signer key is, for `signer-key sealed` (`None` without it): the
/// credentials directory systemd gave the service (`credentials`, its
/// `CREDENTIALS_DIRECTORY`), which must hold `signer-key` in the key file's form
/// ([`node_run::read_sealed_key`]). Refused, with the reason: no credentials directory
/// (the unit loads no credential), no key there or one of another form or mode, and a
/// plaintext `signer-key` in `<state-dir>/keys` (sealed means no copy in the clear: the
/// run sheet's T2 makes the key straight into its credential).
pub fn sealed_signer_dir(
    cfg: &Config,
    credentials: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    if !cfg.signer_key_sealed {
        return Ok(None);
    }
    let plain = cfg
        .state_dir
        .join("keys")
        .join(node_run::key_name(KeyKind::Signer));
    if plain.symlink_metadata().is_ok() {
        return Err(format!(
            "`signer-key sealed`, yet {} is there: a sealed signer has no key file in the clear (RUN-SHEET T2)",
            plain.display()
        ));
    }
    let Some(dir) = credentials else {
        return Err(
            "`signer-key sealed`, and systemd gave no credentials directory: the unit needs LoadCredentialEncrypted=signer-key:<the sealed file> (k5net-signer-sealed.conf, RUN-SHEET T1)"
                .into(),
        );
    };
    match node_run::read_sealed_key(dir, KeyKind::Signer) {
        Ok(_) => Ok(Some(dir.to_path_buf())),
        Err(e) => Err(format!(
            "`signer-key sealed`: {} could not be read ({e})",
            dir.join(node_run::key_name(KeyKind::Signer)).display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("k5net-run-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn key(dir: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join("signer-key");
        // A file left read-only by the case before can't be written over: made anew.
        let _ = std::fs::remove_file(&p);
        let mut b = vec![node_run::KEY_FILE_VERSION];
        b.extend_from_slice(&[0x7A; 32]);
        std::fs::write(&p, &b).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        std::os::unix::fs::chown(&p, None, Some(k5net_io::process::egid())).unwrap();
    }

    fn chmod(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `signer-key sealed` at start-up: the credentials directory systemd gave, holding the
    /// key; refused with no directory, with no key or a key of another mode there, and with
    /// the plaintext left in the key directory. Without the setting, nothing is looked at.
    #[test]
    fn a_sealed_signer_key_is_found_or_the_start_stops() {
        let d = scratch("sealed");
        let id = "00".repeat(32);
        let text = |sealed: bool| {
            format!(
                "network-id {id}\naddress 198.18.0.1\nmesh 198.18.0.0/15\nrole signer\ntunnel off\nstate-dir {}\n{}",
                d.join("state").display(),
                if sealed {
                    format!(
                        "signer-key sealed\nsigner-credential {}\n",
                        d.join("cred").join("signer-key.cred").display()
                    )
                } else {
                    String::new()
                }
            )
        };
        let creds = d.join("credentials");
        let plain = crate::config::parse(&text(false)).unwrap();
        assert_eq!(sealed_signer_dir(&plain, Some(&creds)), Ok(None));
        assert_eq!(sealed_signer_dir(&plain, None), Ok(None));
        let cfg = crate::config::parse(&text(true)).unwrap();
        let e = sealed_signer_dir(&cfg, None).unwrap_err();
        assert!(e.contains("LoadCredentialEncrypted=signer-key"), "{e}");
        let e = sealed_signer_dir(&cfg, Some(&creds)).unwrap_err();
        assert!(e.contains("could not be read"), "{e}");
        key(&creds, 0o440);
        chmod(&creds, 0o755);
        let e = sealed_signer_dir(&cfg, Some(&creds)).unwrap_err();
        assert!(
            e.contains("mode 440, in a directory of mode 755")
                && e.contains("0400, 0600, or 0440 in systemd's credentials directory"),
            "{e}"
        );
        // As systemd 255 hands it to the service's user: 0440, the directory closed to
        // others.
        chmod(&creds, 0o500);
        assert_eq!(
            sealed_signer_dir(&cfg, Some(&creds)),
            Ok(Some(creds.clone()))
        );
        chmod(&creds, 0o700);
        key(&creds, 0o444);
        chmod(&creds, 0o500);
        let e = sealed_signer_dir(&cfg, Some(&creds)).unwrap_err();
        assert!(e.contains("mode 444;"), "{e}");
        chmod(&creds, 0o700);
        key(&creds, 0o400);
        assert_eq!(
            sealed_signer_dir(&cfg, Some(&creds)),
            Ok(Some(creds.clone()))
        );
        key(&d.join("state").join("keys"), 0o600);
        let e = sealed_signer_dir(&cfg, Some(&creds)).unwrap_err();
        assert!(
            e.contains("a sealed signer has no key file in the clear"),
            "{e}"
        );
        // `k5net key`: with `signer-key sealed`, `--signer` alone makes nothing (the key
        // is made sealed or not at all); `--sealed` with a key in the clear there makes
        // nothing; `--sealed` without `--signer`, or without the setting, is refused.
        let conf = d.join("signer.conf");
        let args = |a: &[&str]| -> Vec<String> {
            let mut v = vec!["--config".to_string(), conf.to_str().unwrap().to_string()];
            v.extend(a.iter().map(|x| x.to_string()));
            v
        };
        std::fs::write(&conf, text(true)).unwrap();
        std::fs::remove_dir_all(d.join("state")).unwrap();
        assert_eq!(key_main(&args(&["--signer"])), 1);
        assert!(!d.join("state").exists(), "nothing made");
        assert_eq!(key_main(&args(&["--sealed"])), 2);
        key(&d.join("state").join("keys"), 0o600);
        assert_eq!(key_main(&args(&["--signer", "--sealed"])), 1);
        assert!(!cfg.signer_credential.exists(), "nothing sealed");
        std::fs::write(&conf, text(false)).unwrap();
        assert_eq!(key_main(&args(&["--signer", "--sealed"])), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The sealed key's pieces agree: the drop-in loads the credential named as the key
    /// file is (`signer-key`, the name the daemon reads and `k5net key --signer --sealed`
    /// seals it under) from the configuration's default `signer-credential`; T1 installs
    /// the drop-in where systemd reads it and says `signer-key sealed`, T2 seals the key
    /// with one command and T5c tries the credential on another machine; k5net-remove
    /// removes both directories, and its stand-in test makes both. The package ships the
    /// drop-in and the host check (T0).
    #[test]
    fn the_sealed_keys_pieces_name_the_same_files() {
        let unit = include_str!("units/k5net-signer-sealed.conf");
        let sheet = include_str!("../../../dist/v0.1/RUN-SHEET.md");
        let remove = include_str!("units/k5net-remove");
        let destdir = include_str!("../../../dist/v0.1/test/remove-destdir-test.sh");
        let package = include_str!("../../../dist/v0.1/package.sh");
        let name = node_run::key_name(KeyKind::Signer);
        let (store, cred) = ("/etc/k5net-signer-credstore", "signer-key.cred");
        let load: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("LoadCredentialEncrypted="))
            .collect();
        assert_eq!(load, [format!("{name}:{store}/{cred}")]);
        assert_eq!(config::SEALED_SIGNER_CREDENTIAL, format!("{store}/{cred}"));
        assert_eq!(crate::sealed::credential_name(), name);
        for needed in [
            format!("install -d -m 0700 -o root -g root {store}"),
            "sudo k5net key --signer --sealed --config /etc/k5net-signer/signer.conf".into(),
            format!("systemd-creds decrypt --name={name} {cred} - > /dev/null; echo \"exit $?\""),
            "install -m 0644 k5net-signer-sealed.conf /etc/systemd/system/k5net-signer.service.d/sealed.conf".into(),
            "echo \"signer-key sealed\" >> /etc/k5net-signer/signer.conf".into(),
            "sudo sh signer-host-check.sh > signer-host-check.txt 2>&1".into(),
        ] {
            assert!(sheet.contains(&needed), "RUN-SHEET.md: {needed}");
        }
        let dirs = remove
            .lines()
            .find_map(|l| l.trim().strip_prefix("DIRS=\"/etc/k5net "))
            .expect("k5net-remove's Linux DIRS");
        for d in [store, "/etc/systemd/system/k5net-signer.service.d"] {
            assert!(dirs.split([' ', '"']).any(|x| x == d), "k5net-remove: {d}");
            assert!(
                destdir.contains(&format!("\"$R{d}\"")),
                "remove-destdir-test: {d}"
            );
        }
        assert!(package.contains("cp \"$units/k5net-signer-sealed.conf\" \"$p/\""));
        assert!(package.contains("\"$d/signer-host-check.sh\""));
    }

    /// A stop between the switch's two writes (the key file with the new `peer_id`,
    /// `device-key-next` not yet renamed): the start finishes the promotion and runs as
    /// the new machine. A key file of the device key's own `peer_id`, or of another one
    /// that is not the next key's, is left as it is.
    #[test]
    fn a_start_finishes_a_device_promotion_a_stop_cut_in_two() {
        let p = k5p_crypto::Selected::at_start_up().provider;
        let dir = scratch("promote");
        let keys = dir.join("keys");
        node_run::make_signing_key(&keys, KeyKind::Device).unwrap();
        node_run::make_signing_key_named(&keys, node_run::NEXT_DEVICE_KEY).unwrap();
        let old = node_run::device_peer_id(&p, &keys).unwrap();
        let new = crate::tools::rekey::next_device_public(&p, &keys)
            .map(|k| k5control::state::peer_id(&p, &k))
            .unwrap();
        // The key file still names the old peer_id: nothing to finish.
        let mut file = keyfile::KeyFile::new(&dir, keyfile::load_or_create_as(&dir, old).unwrap());
        assert_eq!(finish_device_promotion(&dir, &keys, old), old);
        assert!(keys.join(node_run::NEXT_DEVICE_KEY).exists());
        // The key file names the new one: finished.
        file.replace_identity(new).unwrap();
        assert_eq!(finish_device_promotion(&dir, &keys, old), new);
        assert!(!keys.join(node_run::NEXT_DEVICE_KEY).exists());
        assert_eq!(node_run::device_peer_id(&p, &keys).unwrap(), new);
        // A key file of a peer_id that is neither: left as it is.
        file.replace_identity([3; 16]).unwrap();
        assert_eq!(finish_device_promotion(&dir, &keys, new), new);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
