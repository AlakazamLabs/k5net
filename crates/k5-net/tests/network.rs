//! A test network made by its own tools and run by real daemons (in-process): `k5net
//! network …` makes entry 0 and every machine's start-up state, `k5net add` is the
//! issuer's tool, and `k5net approve` the key-file approver. Every tool runs through its
//! command-line entry (`k5net_daemon::tools::main`, what `k5net network|add|approve`
//! calls), every daemon command through the command line's own code to the real control
//! socket (`k5net_ctl::cli::run`), each daemon with its real node, a stand-in interface,
//! real UDP on loopback and a state directory of its own. Nothing of the network is
//! written by the test: the keys are made by `k5net key` on each machine's disk, and
//! every file a daemon starts from is a tool's.
//!
//! **The machines.** Two hubs; the signer host (a member with the role signer); the
//! admin's machine (a member with the role admin, the issuer); and a machine that joins.
//! The two tokens are key files on the admin's machine. The network needs both tokens
//! for a routine change and one for a removal.
//!
//! **What the test plays:** the person carrying files between machines (they share one
//! disk here) and comparing the two CHECK CODEs; and each machine's address map (the
//! daemons are on one loopback, so each sees the others at their roster addresses).
//!
//! The release binary's run of the same, in network namespaces on a lent machine, is
//! `tests/network_host.rs`.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::io::{self, IoSlice, Write};
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use k5control::entry::{Approval, Change, SignedEntry};
use k5control::sig::{HybridSecret, Rnd};
use k5net_daemon::config::Config;
use k5net_daemon::control::{self, Access};
use k5net_daemon::daemon::{Daemon, Device, Opened};
use k5net_daemon::node::Answer;
use k5net_daemon::node::run::OwnedCommand;
use k5net_daemon::tools::{self, TEST_NETWORK_FILE, Token, approver};
use k5net_daemon::{hex, keyfile, run};
use k5net_io::{GroConfig, PacketSink, PacketSource, VNET_HDR_LEN};
use k5node::files;
use k5p_crypto::RustCrypto;
use k5roster::reroot::Machine as Roster;

const P: RustCrypto = RustCrypto;

/// A hosts file's own lines, before k5net's names block.
const HOSTS: &str = "127.0.0.1\tlocalhost\n::1\tlocalhost\n192.168.1.5 printer.lan\n";
static SERIAL: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------------------
// The stand-in interface: what the daemon writes to it is kept (`Stand::written`), and a
// test can hand it an IP packet as if the machine's own stack had sent it
// (`Machine::inject`).

/// The packets a daemon wrote to its stand-in interface.
type Written = Arc<Mutex<Vec<Vec<u8>>>>;

struct Queue(UnixDatagram, Written);

impl PacketSource for Queue {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl PacketSink for Queue {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let mut p = Vec::new();
        for part in parts {
            p.extend_from_slice(part);
        }
        let n = p.len();
        self.1.lock().unwrap().push(p);
        Ok(n)
    }
}

impl AsFd for Queue {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

struct Stand {
    /// The test's end of each lane's queue: what is sent there, the daemon reads.
    ends: Arc<Mutex<Vec<UnixDatagram>>>,
    written: Written,
}

impl Device for Stand {
    type Queue = Queue;

    fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<Queue>> {
        let mut queues = Vec::new();
        let mut ends = self.ends.lock().unwrap();
        ends.clear();
        for _ in 0..lanes {
            let (d, k) = UnixDatagram::pair()?;
            d.set_nonblocking(true)?;
            queues.push(Queue(d, Arc::clone(&self.written)));
            ends.push(k);
        }
        Ok(Opened {
            queues,
            name: "mem0".into(),
            index: None,
            gro: GroConfig::OFF,
            offloads: "none (a stand-in)".into(),
        })
    }

    fn kernel(&self) -> bool {
        false
    }

    fn exists(&self, _name: &str) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------
// The machines.

fn scratch(name: &str) -> PathBuf {
    let mut n = [0u8; 4];
    k5net_daemon::random::os_random(&mut n).unwrap();
    let d = std::env::temp_dir().join(format!("k5netw-{name}-{}", hex::encode(&n)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Hub,
    Member,
    Signer,
}

struct Running {
    daemon: Arc<Mutex<Daemon<Stand>>>,
    ends: Arc<Mutex<Vec<UnixDatagram>>>,
    written: Written,
    stop: Arc<AtomicBool>,
    serving: JoinHandle<()>,
}

struct Machine {
    name: &'static str,
    role: Role,
    dir: PathBuf,
    conf: PathBuf,
    address: &'static str,
    real: SocketAddr,
    virt: SocketAddr,
    map: Vec<(SocketAddr, SocketAddr)>,
    id: [u8; 16],
    up: Option<Running>,
}

impl Machine {
    /// A machine's disk, its configuration (for a network not made yet), and its keys
    /// made on it by `k5net key`.
    fn new(name: &'static str, role: Role, address: &'static str, virt: &str) -> Machine {
        let dir = scratch(name);
        let mut m = Machine {
            name,
            role,
            conf: dir.join("k5net.conf"),
            dir,
            address,
            real: common::free_ports(1),
            virt: virt.parse().unwrap(),
            map: Vec::new(),
            id: [0; 16],
            up: None,
        };
        m.write_config(&[0; 32]);
        let mut key = vec!["key".to_string(), "--config".into(), m.conf_str()];
        if role == Role::Signer {
            key.push("--signer".into());
        }
        assert_eq!(run::main(&key), 0, "{name}: k5net key");
        m.id = run_device_id(&m.dir);
        m
    }

    fn conf_str(&self) -> String {
        self.conf.display().to_string()
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("run").join("k5net.sock")
    }

    fn write_config(&self, network: &[u8; 32]) {
        let text = format!(
            "network-id {}\naddress {}\nmesh 198.18.0.0/24\nmesh 2001:2::/48\nlisten {}\n\
             mtu 1400\nrole {}\nstate-dir {}\nsocket {}\nuser-socket off\nlog info\n\
             names hosts:{}\n",
            hex::encode(network),
            self.address,
            self.real,
            match self.role {
                Role::Hub => "hub",
                Role::Member => "member",
                Role::Signer => "signer",
            },
            self.dir.display(),
            self.socket().display(),
            self.hosts().display(),
        );
        std::fs::write(&self.conf, text).unwrap();
        if !self.hosts().exists() {
            std::fs::write(self.hosts(), HOSTS).unwrap();
        }
    }

    /// The machine's own hosts file (`names hosts:<path>`), in place of /etc/hosts.
    fn hosts(&self) -> PathBuf {
        self.dir.join("hosts")
    }

    /// A tool run on this machine: its exit code, what it printed and what it said on
    /// standard error.
    fn tool(&self, words: &[&str]) -> (i32, String, String) {
        let mut args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
        if !args.iter().any(|a| a == "--config")
            && !matches!(words, ["network", "token" | "standby" | "create", ..])
        {
            args.push("--config".into());
            args.push(self.conf_str());
        }
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = tools::main(&args, &mut out, &mut err).expect("a tool");
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    /// `k5net --socket <this machine's> <words…>`.
    fn ctl(&self, words: &[&str]) -> (i32, String, String) {
        let mut args = vec!["--socket".to_string(), self.socket().display().to_string()];
        args.extend(words.iter().map(|w| (*w).to_string()));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = k5net_ctl::cli::run(&args, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    /// The daemon, from the configuration file and the files in its state directory
    /// (the address map aside), brought up and its socket served.
    fn start(&mut self) {
        let mut cfg = run::read_config(&self.conf).expect("the configuration");
        cfg.address_map = self.map.clone();
        let socket = cfg.socket.clone();
        let key = keyfile::load_or_create_as(&self.dir, self.id).unwrap();
        let (ends, written): (Arc<Mutex<Vec<UnixDatagram>>>, Written) = Default::default();
        let mut daemon = Daemon::with_control(
            cfg,
            key,
            self.id,
            Vec::new(),
            Stand {
                ends: Arc::clone(&ends),
                written: Arc::clone(&written),
            },
            k5node::Node::new(),
            false,
        )
        .unwrap_or_else(|e| panic!("{}: the daemon: {e}", self.name));
        daemon
            .up()
            .unwrap_or_else(|e| panic!("{}: up: {e}", self.name));
        let daemon = Arc::new(Mutex::new(daemon));
        let listener = control::bind_socket(&socket).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (d, st) = (Arc::clone(&daemon), Arc::clone(&stop));
        let access = Access {
            uid: k5net_io::process::euid(),
            peer_uid: |s| k5net_io::process::peer_uid(s),
        };
        let serving = std::thread::spawn(move || {
            control::serve(d, listener, &socket, access, None, &st).expect("the socket");
        });
        self.up = Some(Running {
            daemon,
            ends,
            written,
            stop,
            serving,
        });
    }

    /// An IP packet handed to the daemon as if this machine's own stack had sent it (lane
    /// 0's queue, behind the interface's virtio-net header, as a TUN gives it).
    fn inject(&self, pkt: &[u8]) {
        let up = self.up.as_ref().expect("running");
        let mut w = vec![0u8; VNET_HDR_LEN];
        w.extend_from_slice(pkt);
        let ends = up.ends.lock().unwrap();
        ends.first().expect("an open interface").send(&w).unwrap();
    }

    /// The UDP packets the daemon wrote to its interface since last asked, by destination
    /// port.
    fn udp_written(&self) -> Vec<u16> {
        let up = self.up.as_ref().expect("running");
        let mut w = up.written.lock().unwrap();
        let ports = w
            .iter()
            .filter_map(|p| p.get(VNET_HDR_LEN..))
            .filter(|p| p.len() >= 28 && p[0] >> 4 == 4 && p[9] == 17)
            .map(|p| {
                let ihl = usize::from(p[0] & 0x0f) * 4;
                u16::from_be_bytes([p[ihl + 2], p[ihl + 3]])
            })
            .collect();
        w.clear();
        ports
    }

    fn daemon(&self) -> std::sync::MutexGuard<'_, Daemon<Stand>> {
        self.up.as_ref().expect("running").daemon.lock().unwrap()
    }

    fn status(&self) -> String {
        let Some(port) = self.daemon().port() else {
            return "no node".into();
        };
        match port.call(OwnedCommand::Status, Duration::from_secs(5)) {
            Some(Answer::Done(t)) => t,
            other => format!("no status: {other:?}"),
        }
    }

    fn ready(&self) -> bool {
        self.daemon().node_view().is_some_and(|v| v.ready)
    }

    fn alarms(&self) -> Vec<String> {
        self.daemon()
            .node_view()
            .map(|v| v.alarms.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// The head epoch of the roster this machine has saved (what the tools read).
    fn saved_epoch(&self) -> Option<u64> {
        let bytes = std::fs::read(self.dir.join("state")).ok()?;
        let saved = files::read_state(&P, &bytes).ok()?;
        Some(Roster::restore(&P, &saved, None).ok()?.log().head_epoch())
    }

    fn stop(&mut self) {
        if let Some(r) = self.up.take() {
            r.stop.store(true, Ordering::SeqCst);
            r.serving.join().unwrap();
        }
    }
}

fn run_device_id(dir: &Path) -> [u8; 16] {
    k5net_daemon::node::run::device_peer_id(&P, &dir.join("keys")).unwrap()
}

/// A writer the test reads while the command runs.
struct Shared(Arc<Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The six digits after `CHECK CODE ` in a text, if any.
fn code_in(text: &str) -> Option<String> {
    let at = text.find("CHECK CODE ")? + 11;
    let code = text.get(at..at + 6)?;
    code.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| code.to_string())
}

/// The word after `what` in a text.
fn after<'a>(text: &'a str, what: &str) -> &'a str {
    let at = text
        .find(what)
        .unwrap_or_else(|| panic!("`{what}` in:\n{text}"))
        + what.len();
    text[at..].split_whitespace().next().unwrap()
}

fn until(what: &str, secs: u64, mut f: impl FnMut() -> bool, why: impl Fn() -> String) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(
            Instant::now() < end,
            "{what}: not within {secs} s\n{}",
            why()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

// ---------------------------------------------------------------------------------------

struct Net {
    hub_a: Machine,
    hub_b: Machine,
    signer: Machine,
    admin: Machine,
    joiner: Machine,
    desk: PathBuf,
}

impl Net {
    fn all(&self) -> [&Machine; 5] {
        [
            &self.hub_a,
            &self.hub_b,
            &self.signer,
            &self.admin,
            &self.joiner,
        ]
    }

    fn where_all(&self) -> String {
        self.all()
            .iter()
            .map(|m| {
                if m.up.is_some() {
                    format!("{}: {}\n", m.name, m.status())
                } else {
                    format!("{}: down\n", m.name)
                }
            })
            .collect()
    }

    fn end(mut self) {
        for m in [
            &mut self.hub_a,
            &mut self.hub_b,
            &mut self.signer,
            &mut self.admin,
            &mut self.joiner,
        ] {
            m.stop();
            let _ = std::fs::remove_dir_all(&m.dir);
        }
    }
}

/// The machines with their keys, each machine's record carried to the admin's desk, the
/// two tokens and the standby key made there, and the network's configuration.
fn machines() -> Net {
    machines_with_signer_at("198.19.0.23:4000")
}

/// [`machines`], with the signer's socket seen at `signer_at` (its address map): an
/// address of its own, or one on a hub's host.
fn machines_with_signer_at(signer_at: &str) -> Net {
    // Hub A's tunnel address is the network's first host address: `k5net add` must not
    // give it to a new member (no roster holds a hub's tunnel address).
    let hub_a = Machine::new("hub-a", Role::Hub, "198.18.0.1", "198.19.0.1:5000");
    let hub_b = Machine::new("hub-b", Role::Hub, "198.18.0.202", "198.19.0.2:5000");
    let signer = Machine::new("signer", Role::Signer, "198.18.0.23", signer_at);
    let admin = Machine::new("admin", Role::Member, "198.18.0.21", "198.19.0.21:4000");
    let joiner = Machine::new("joiner", Role::Member, "198.18.0.177", "198.19.0.30:4000");
    let desk = admin.dir.join("desk");
    std::fs::create_dir_all(&desk).unwrap();
    for m in [&hub_a, &hub_b, &signer, &admin] {
        let rec = desk.join(format!("{}.record", m.name));
        let (c, out, err) = m.tool(&["network", "record", rec.to_str().unwrap()]);
        assert_eq!(c, 0, "{}: {out}{err}", m.name);
        assert!(out.contains(&hex::encode(&m.id)), "{out}");
    }
    let mut records = Vec::new();
    for t in ["t1", "t2"] {
        let (c, out, err) = admin.tool(&["network", "token", desk.join(t).to_str().unwrap()]);
        assert_eq!(c, 0, "{out}{err}");
        assert!(out.starts_with(tools::BANNER), "{out}");
        assert_eq!(mode(&desk.join(t)), 0o600);
        records.push(after(&out, "\ntoken ").to_string());
    }
    let (c, out, err) = admin.tool(&[
        "network",
        "standby",
        desk.join("standby.key").to_str().unwrap(),
        desk.join("standby.public").to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "{out}{err}");
    let conf = format!(
        "# the test network\nname lab\ntest-network yes\nv4 198.18.0.0/24\nv6 2001:2::/48\n\
         signer signer.record\nstandby standby.public\ntoken {}\ntoken {}\n\
         hub hub-a.record 198.19.0.1:5000\nhub hub-b.record 198.19.0.2:5000\n\
         hub-address hub-a.record 198.18.0.1 2001:2:0:1::1\n\
         hub-address hub-b.record 198.18.0.202\n\
         member admin.record alpha admin 198.18.0.21 2001:2:0:21::1\n\
         member signer.record sig signer 198.18.0.23 2001:2:0:23::1\n\
         routine-need 2\nremove-need 1\nhold-one 86400\nrules lab-rules.conf\n",
        records[0], records[1]
    );
    // The rules from a file beside it (`rules <file>`), as the fleet's policy is named.
    std::fs::write(
        desk.join("lab-rules.conf"),
        "# the test network's one rule\nrule any any any\n",
    )
    .unwrap();
    std::fs::write(desk.join("network.conf"), &conf).unwrap();
    // The same without the test network's line: refused.
    std::fs::write(
        desk.join("real.conf"),
        conf.replace("test-network yes\n", ""),
    )
    .unwrap();
    let mut net = Net {
        hub_a,
        hub_b,
        signer,
        admin,
        joiner,
        desk,
    };
    let pairs: Vec<(SocketAddr, SocketAddr)> = net.all().iter().map(|m| (m.real, m.virt)).collect();
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
        &mut net.joiner,
    ] {
        m.map = pairs.clone();
    }
    net
}

fn desk(net: &Net, f: &str) -> String {
    net.desk.join(f).display().to_string()
}

/// Entry 0 as `create` wrote it, with its approvals replaced.
fn with_approvals(net: &Net, approvals: Vec<Approval>, name: &str) -> String {
    let mut e =
        SignedEntry::decode(&std::fs::read(desk(net, "lab.entry0.approved")).unwrap()).unwrap();
    e.approvals = approvals;
    let path = desk(net, name);
    std::fs::write(&path, e.encode()).unwrap();
    path
}

#[test]
fn a_test_network_is_made_by_its_tools_and_a_machine_joins_it() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut net = machines();
    let (admin, conf) = (&net.admin, desk(&net, "network.conf"));
    let (t1, t2) = (desk(&net, "t1"), desk(&net, "t2"));

    // ---- `network create`.
    // A network that is not a test network is not made: its approvers would be devices.
    let (c, _, err) = admin.tool(&[
        "network",
        "create",
        &desk(&net, "real.conf"),
        "--token",
        &t1,
        "--token",
        &t2,
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(
        err.contains("Token key files are for a test network only"),
        "{err}"
    );
    // Every hub's tunnel addresses are named, and none is a member's.
    let text = std::fs::read_to_string(&conf).unwrap();
    for (name, from, to, want) in [
        (
            "nohub.conf",
            "hub-address hub-b.record 198.18.0.202\n",
            "",
            "no `hub-address` line for hub",
        ),
        (
            "clash.conf",
            "hub-address hub-b.record 198.18.0.202",
            "hub-address hub-b.record 198.18.0.21",
            "is a member's or another hub's",
        ),
        (
            "clash6.conf",
            "hub-address hub-b.record 198.18.0.202",
            "hub-address hub-b.record 198.18.0.202 2001:2:0:21::7",
            "inside a /64 of a member or of another hub",
        ),
    ] {
        assert!(text.contains(from), "{from}");
        std::fs::write(net.desk.join(name), text.replace(from, to)).unwrap();
        let (c, _, err) = admin.tool(&[
            "network",
            "create",
            &desk(&net, name),
            "--token",
            &t1,
            "--token",
            &t2,
            "--out",
            &desk(&net, "bad.approved"),
        ]);
        assert_eq!(c, 1, "{name}: {err}");
        assert!(err.contains(want), "{name}: {err}");
        assert!(!net.desk.join("bad.approved").exists());
    }
    // Entry 0 needs every listed token: one key file is refused, and nothing written.
    let (c, _, err) = admin.tool(&[
        "network",
        "create",
        &conf,
        "--token",
        &t1,
        "--out",
        &desk(&net, "one.approved"),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("needs the approval of every token"), "{err}");
    assert!(!net.desk.join("one.approved").exists());
    let approved = desk(&net, "lab.entry0.approved");
    let (c, out, err) = admin.tool(&[
        "network", "create", &conf, "--token", &t1, "--token", &t2, "--out", &approved,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.starts_with(tools::BANNER), "{out}");
    let network: [u8; 32] = hex::decode(after(&out, "network lab: id ")).unwrap();
    let e0 = SignedEntry::decode(&std::fs::read(&approved).unwrap()).unwrap();
    assert_eq!(e0.body.entry_id(&P), network);
    assert_eq!(e0.approvals.len(), 2);
    assert!(e0.cosign.is_none());
    let Ok(Change::Birth(st)) = e0.body.change(&P) else {
        panic!("a birth")
    };
    e0.verify_approvals(&P, &st.admin)
        .expect("both approvals verify over this body");
    assert_eq!(st.hubs.len(), 2);
    assert_eq!(st.members.len(), 2);
    assert_eq!((st.policy.routine_need, st.policy.remove_need), (2, 1));
    for m in net.all() {
        m.write_config(&network);
    }

    // ---- `network cosign`, refusing what is not entry 0 as every listed token made it.
    // Too few approvals.
    let one = with_approvals(&net, e0.approvals[..1].to_vec(), "few.approved");
    let (c, _, err) = net.signer.tool(&[
        "network",
        "cosign",
        &one,
        "--out",
        &desk(&net, "few.entry0"),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(
        err.contains("needs a good approval by every token"),
        "{err}"
    );
    // An approval over another body: the second token's signature over the digest of an
    // entry 0 with other leases.
    let mut other = (*st).clone();
    other.leases[3] = 600;
    let other_digest = tools::network::birth_body(&P, &other).approval_digest(&P);
    let tok2 = Token::read(&P, Path::new(&t2)).unwrap();
    let i2 = st.admin.iter().position(|r| r == &tok2.record).unwrap();
    let mut moved = e0.approvals.clone();
    moved[i2] = Approval::Indexed(i2 as u8, tok2.sign(&other_digest).unwrap());
    let moved = with_approvals(&net, moved, "moved.approved");
    let (c, _, err) = net.signer.tool(&[
        "network",
        "cosign",
        &moved,
        "--out",
        &desk(&net, "moved.entry0"),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(
        err.contains("needs a good approval by every token"),
        "{err}"
    );
    // Only the signer host co-signs.
    let (c, _, err) = net.admin.tool(&["network", "cosign", &approved]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("not the signer"), "{err}");
    for f in ["few.entry0", "moved.entry0"] {
        assert!(!net.desk.join(f).exists(), "{f}");
    }
    assert!(
        !net.signer.dir.join("state").exists(),
        "nothing written at a refusal"
    );
    let entry0 = desk(&net, "lab.entry0");
    let (c, out, err) = net
        .signer
        .tool(&["network", "cosign", &approved, "--out", &entry0]);
    assert_eq!(c, 0, "{out}{err}");
    let signed = SignedEntry::decode(&std::fs::read(&entry0).unwrap()).unwrap();
    signed
        .verify_cosign(&st.signer)
        .expect("co-signed by the listed signer");
    // The signer's start-up state: its roster, top, est, its time and an EMPTY record.
    let sd = &net.signer.dir;
    let record = files::read_signer_record(&P, &std::fs::read(sd.join("signer-record")).unwrap())
        .expect("the signer's record");
    assert_eq!(record, k5signer::Records::default());
    assert_eq!(
        files::read_signer_time(&P, &std::fs::read(sd.join("signer-time")).unwrap()),
        Ok(0)
    );
    assert_eq!(
        files::read_est(&P, &std::fs::read(sd.join("est")).unwrap()),
        Ok(0)
    );
    assert_eq!(net.signer.saved_epoch(), Some(0));
    assert_eq!(tools::test_network_mark(sd), Some(network));
    // Never a second time over a roster that is there.
    let (c, _, err) = net.signer.tool(&[
        "network",
        "cosign",
        &approved,
        "--out",
        &desk(&net, "again.entry0"),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("exists"), "{err}");

    // ---- `network start` on the hubs and the admin's machine, refusing an entry 0 that
    // is not co-signed by the listed signer, or not approved by every listed token even
    // when the signer co-signed it.
    let (c, _, err) = net.hub_a.tool(&["network", "start", &approved]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("not co-signed by the signer key"), "{err}");
    let signer_key = {
        let key = k5net_daemon::node::run::read_signing_key(
            &net.signer.dir.join("keys"),
            k5net_daemon::node::KeyKind::Signer,
        )
        .unwrap();
        let seed: [u8; 32] = key.bytes().try_into().unwrap();
        HybridSecret::from_seed(&P, &seed).unwrap()
    };
    let cosigned_by = |k: &HybridSecret, approvals: Vec<Approval>, name: &str| {
        let mut e = SignedEntry {
            approvals,
            cosign: None,
            ..signed.clone()
        };
        e.cosign = Some(
            k.sign(
                b"k5r cosign",
                &e.cosign_object(),
                Rnd::fresh(&mut tools::Os),
            )
            .unwrap(),
        );
        let path = desk(&net, name);
        std::fs::write(&path, e.encode()).unwrap();
        path
    };
    let few = cosigned_by(&signer_key, signed.approvals[..1].to_vec(), "few.cosigned");
    let moved_signed = {
        let mut a = signed.approvals.clone();
        a[i2] = Approval::Indexed(i2 as u8, tok2.sign(&other_digest).unwrap());
        cosigned_by(&signer_key, a, "moved.cosigned")
    };
    let standby = {
        let b = std::fs::read(net.desk.join("standby.key")).unwrap();
        HybridSecret::from_seed(&P, &b[1..].try_into().unwrap()).unwrap()
    };
    let by_standby = cosigned_by(&standby, signed.approvals.clone(), "standby.cosigned");
    for (file, want) in [
        (&few, "needs a good approval by every token"),
        (&moved_signed, "needs a good approval by every token"),
        (&by_standby, "not co-signed by the signer key"),
    ] {
        let (c, _, err) = net.hub_a.tool(&["network", "start", file]);
        assert_eq!(c, 1, "{file}: {err}");
        assert!(err.contains(want), "{file}: {err}");
    }
    assert!(!net.hub_a.dir.join("state").exists());
    for m in [&net.hub_a, &net.hub_b, &net.admin] {
        let (c, out, err) = m.tool(&["network", "start", &entry0]);
        assert_eq!(c, 0, "{}: {out}{err}", m.name);
        assert_eq!(m.saved_epoch(), Some(0), "{}", m.name);
        assert_eq!(tools::test_network_mark(&m.dir), Some(network));
        assert!(!m.dir.join("signer-record").exists());
    }
    // The joiner is in no entry 0: it joins.
    let (c, _, err) = net.joiner.tool(&["network", "start", &entry0]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("not a member of entry 0"), "{err}");

    // ---- The daemons, each from what the tools wrote.
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
        &mut net.joiner,
    ] {
        m.start();
    }
    until(
        "the hubs, the signer and the admin run, and the signer caught up",
        90,
        || {
            net.hub_a.ready()
                && net.hub_b.ready()
                && net.signer.ready()
                && net.admin.ready()
                && net.signer.status().contains("caught up: true")
        },
        || net.where_all(),
    );
    assert!(!net.joiner.ready());
    // A fresh signer, not one that lost its record: no alarm about its record.
    let alarms = net.signer.alarms();
    assert!(
        !alarms.iter().any(|a| a.contains("signer-record")),
        "the signer started as one that lost its record: {alarms:?}"
    );

    // ---- The approver is for the test network only: with no mark, or a mark of another
    // network, it refuses before it shows anything.
    let mark = net.admin.dir.join(TEST_NETWORK_FILE);
    let kept = std::fs::read(&mark).unwrap();
    std::fs::remove_file(&mark).unwrap();
    let (c, out, err) = net.admin.tool(&[
        "approve",
        "leases",
        "laptop=600",
        "--token",
        &t1,
        "--token",
        &t2,
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(
        err.contains("test network only") && out.is_empty(),
        "{out}{err}"
    );
    std::fs::write(&mark, format!("k5net test network {}\n", "ab".repeat(32))).unwrap();
    let (c, out, err) = net.admin.tool(&[
        "add",
        "nobody",
        "--token",
        &t1,
        "--network",
        &conf,
        "--out",
        net.desk.to_str().unwrap(),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(
        err.contains("test network only") && out.is_empty(),
        "{out}{err}"
    );
    assert!(!net.desk.join("nobody.code").exists());
    std::fs::write(&mark, kept).unwrap();

    // ---- The issuer's tool. Addresses picked by the tool when none is given.
    let spare_dir = net.desk.join("spare");
    std::fs::create_dir_all(&spare_dir).unwrap();
    // The network's configuration is needed: the hubs' tunnel addresses are in no roster.
    let (c, _, err) = net.admin.tool(&["add", "spare", "--token", &t1]);
    assert_eq!(c, 2, "{err}");
    assert!(err.contains("--network <network.conf>"), "{err}");
    // Another network's configuration is refused (another v4 makes another entry 0).
    std::fs::write(
        net.desk.join("other.conf"),
        std::fs::read_to_string(&conf)
            .unwrap()
            .replace("v4 198.18.0.0/24", "v4 198.18.0.0/23"),
    )
    .unwrap();
    let (c, _, err) = net.admin.tool(&[
        "add",
        "spare",
        "--token",
        &t1,
        "--network",
        &desk(&net, "other.conf"),
        "--out",
        spare_dir.to_str().unwrap(),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(
        err.contains("does not make this network's entry 0"),
        "{err}"
    );
    // An address the configuration names is never given: a hub's (B's IPv4, A's IPv6
    // /64), and the signer host's (a member of entry 0).
    for (flag, addr) in [
        ("--v4", "198.18.0.202"),
        ("--v4", "198.18.0.23"),
        ("--v6", "2001:2:0:1::9"),
    ] {
        let (c, _, err) = net.admin.tool(&[
            "add",
            "spare",
            "--token",
            &t1,
            "--network",
            &conf,
            flag,
            addr,
            "--out",
            spare_dir.to_str().unwrap(),
        ]);
        assert_eq!(c, 1, "{addr}: {err}");
        assert!(err.contains("not"), "{addr}: {err}");
    }
    // Picked: the first free ones skip hub A's 198.18.0.1 and its /64 2001:2:0:1::/64.
    let (c, out, err) = net.admin.tool(&[
        "add",
        "spare",
        "--token",
        &t1,
        "--network",
        &conf,
        "--out",
        spare_dir.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("at 198.18.0.2 and 2001:2:0:2::1"), "{out}");
    // The guest's invite, at the joiner's configured addresses.
    let (c, out, err) = net.admin.tool(&[
        "add",
        "guest",
        "--token",
        &t1,
        "--network",
        &conf,
        "--v4",
        "198.18.0.177",
        "--v6",
        "2001:2:0:4077::1",
        "--out",
        net.desk.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.starts_with(tools::BANNER), "{out}");
    let id_hex = after(&out, "\ninvite ").to_string();
    let (request, code_file, line_file) = (
        desk(&net, "guest.invite-request"),
        desk(&net, "guest.code"),
        desk(&net, "guest.join-line"),
    );
    assert_eq!(std::fs::read(&request).unwrap().len(), 234);
    for f in [&request, &code_file, &line_file] {
        assert_eq!(mode(Path::new(f)), 0o600, "{f}");
    }
    let line = std::fs::read_to_string(&line_file).unwrap();
    assert!(!out.contains(line.trim()), "the join line is never printed");
    // The signer's console co-signs it; the admin's daemon issues it to both hubs. The
    // files a daemon reads and writes for these, and the approver's, are inside its
    // machine's state directory (the service's sandbox hides /home and /tmp): one
    // outside it is refused with that reason, and nothing is done.
    let signed_invite = desk(&net, "guest.invite");
    let (c, _, err) = net.signer.ctl(&["cosign-invite", &request, &signed_invite]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains(tools::STATE_DIR_ONLY), "{err}");
    assert!(!net.desk.join("guest.invite").exists());
    let sdesk = net.signer.dir.join("desk");
    std::fs::create_dir_all(&sdesk).unwrap();
    let (s_request, s_signed) = (
        sdesk.join("guest.invite-request"),
        sdesk.join("guest.invite"),
    );
    std::fs::copy(&request, &s_request).unwrap();
    let (c, out, err) = net.signer.ctl(&[
        "cosign-invite",
        s_request.to_str().unwrap(),
        s_signed.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "{out}{err}");
    // An invite file outside the admin's state directory: refused.
    let (c, _, err) = net
        .admin
        .ctl(&["invite", "issue", s_signed.to_str().unwrap(), &code_file]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains(tools::STATE_DIR_ONLY), "{err}");
    std::fs::copy(&s_signed, &signed_invite).unwrap();
    let (c, out, err) = net
        .admin
        .ctl(&["invite", "issue", &signed_invite, &code_file]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("sent to 2 hub(s)"), "{out}");
    let (ha, hb) = (
        hex::encode(&net.hub_a.id[..4]),
        hex::encode(&net.hub_b.id[..4]),
    );
    until(
        "both hubs hold the invite",
        30,
        || {
            let s = net.admin.status();
            s.contains(&format!("{ha} code 0")) && s.contains(&format!("{hb} code 0"))
        },
        || net.where_all(),
    );

    // ---- The join, by the line in its file.
    let shown = Arc::new(Mutex::new(Vec::new()));
    let joining = {
        let args = vec![
            "--socket".to_string(),
            net.joiner.socket().display().to_string(),
            "join".to_string(),
            line_file.clone(),
        ];
        let o = Arc::clone(&shown);
        std::thread::spawn(move || {
            let mut w = Shared(o);
            let mut err = Shared(Arc::new(Mutex::new(Vec::new())));
            let code = k5net_ctl::cli::run(&args, &mut w, &mut err);
            let e = err.0.lock().unwrap().clone();
            w.0.lock().unwrap().extend_from_slice(&e);
            code
        })
    };
    until(
        "both screens show a check code",
        60,
        || {
            code_in(&String::from_utf8_lossy(&shown.lock().unwrap())).is_some()
                && code_in(&net.admin.status()).is_some()
        },
        || {
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&shown.lock().unwrap()),
                net.where_all()
            )
        },
    );
    let mine = code_in(&String::from_utf8_lossy(&shown.lock().unwrap())).unwrap();
    assert_eq!(
        code_in(&net.admin.status()).unwrap(),
        mine,
        "the two check codes"
    );
    // While the join is on, the joiner's data loop holds the invite's principal (its
    // entry made at `JoinThrough`), and no join entry of it has gone yet: so the drop
    // checked once the join is over can fail.
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&hex::decode::<8>(&id_hex).unwrap());
    {
        let live = net.joiner.daemon().live().expect("the joiner's data loop");
        assert!(
            live.observer.has_peer(&principal),
            "the joiner holds the invite's principal while its join is on\n{}",
            net.where_all()
        );
        assert_eq!(live.observer.node_counts().join_entries_gone, 0);
    }
    let add_file = desk(&net, "guest.add");
    let (c, out, err) = net
        .admin
        .ctl(&["invite", "decide", &id_hex, "yes", &add_file]);
    assert_eq!(c, 0, "{out}{err}");
    // The maker of the add file says the member record's fingerprint, as each approver's
    // screen shows it.
    let add_bytes = std::fs::read(&add_file).unwrap();
    let add_body = SignedEntry::decode(&add_bytes)
        .map(|e| e.body)
        .or_else(|_| k5control::entry::Body::decode(&add_bytes))
        .unwrap();
    let Ok(Change::AddMember(added)) = add_body.change(&P) else {
        panic!("the add file adds a member")
    };
    let added_fp = tools::member_fp(&P, &added);
    assert!(
        out.contains(&format!("the member record's fingerprint is {added_fp}")),
        "{out}"
    );

    // ---- The key-file approver: first it shows, and signs nothing.
    let approve = |extra: &[&str]| {
        let mut w = vec![
            "approve",
            add_file.as_str(),
            "--token",
            t1.as_str(),
            "--token",
            t2.as_str(),
        ];
        w.extend_from_slice(extra);
        net.admin.tool(&w)
    };
    let (c, out, err) = approve(&[]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.starts_with(tools::BANNER), "{out}");
    assert!(
        out.contains("ADDS member guest (server) at 198.18.0.177"),
        "{out}"
    );
    assert!(out.contains(&format!("record {added_fp}")), "{out}");
    assert!(out.contains("needs 2 token approvals"), "{out}");
    assert!(out.contains("nothing was signed"), "{out}");
    let entry = after(&out, "\nentry ").to_string();
    // A confirmation of another body, and one token where two are needed: refused.
    let zero_out = desk(&net, "zero.approved");
    let (c, _, err) = approve(&["--confirm", &"0".repeat(64), "--out", &zero_out]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("not this body's entry id"), "{err}");
    let (c, _, err) = net.admin.tool(&[
        "approve",
        &add_file,
        "--token",
        &t1,
        "--confirm",
        &entry,
        "--out",
        &zero_out,
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("needs exactly 2 token approvals"), "{err}");
    // An approval written outside the state directory: refused before anything is signed.
    let outside = net.signer.dir.join("desk").join("guest.approved");
    let (c, _, err) = approve(&["--confirm", &entry, "--out", outside.to_str().unwrap()]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains(tools::STATE_DIR_ONLY), "{err}");
    assert!(!outside.exists());
    let add_out = desk(&net, "guest.approved");
    let (c, out, err) = approve(&["--confirm", &entry, "--out", &add_out]);
    assert_eq!(c, 0, "{out}{err}");
    let approved_add = SignedEntry::decode(&std::fs::read(&add_out).unwrap()).unwrap();
    assert_eq!(hex::encode(&approved_add.body.entry_id(&P)), entry);
    assert_eq!(approved_add.approvals.len(), 2);
    approved_add
        .verify_approvals(&P, &st.admin)
        .expect("the approvals verify over the body they are on");
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{add_out}.submit")]);
    assert_eq!(c, 0, "{out}{err}");

    // ---- The joiner becomes a member.
    let t0 = Instant::now();
    while !joining.is_finished() {
        assert!(
            t0.elapsed() < Duration::from_secs(150),
            "`k5net join` did not end: {}\n{}",
            String::from_utf8_lossy(&shown.lock().unwrap()),
            net.where_all()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let code = joining.join().unwrap();
    let said = String::from_utf8_lossy(&shown.lock().unwrap()).to_string();
    assert_eq!(code, 0, "{said}\n{}", net.where_all());
    assert!(
        said.contains(&format!(
            "joined: this machine is a member of the network {}",
            hex::encode(&network)
        )),
        "{said}"
    );
    assert!(net.joiner.ready());
    // The join is over (control §9.2 step 7): the joiner's data loop holds the invite's
    // principal no more once no session with it is left, and that is the join's drop (its
    // join entry gone, counted), not the entry lost some other way.
    until(
        "the joiner dropped the invite's principal",
        30,
        || {
            net.joiner
                .daemon()
                .live()
                .is_some_and(|l| !l.observer.has_peer(&principal))
        },
        || net.where_all(),
    );
    // Read before the assertion: its message asks every daemon for its status, and the
    // daemon's lock taken here must be let go first (held across it, a failure hangs).
    let gone = net
        .joiner
        .daemon()
        .live()
        .expect("the joiner's data loop")
        .observer
        .node_counts()
        .join_entries_gone;
    assert_eq!(
        gone,
        1,
        "the joiner's join entry went with its join\n{}",
        net.where_all()
    );
    until(
        "the admin saved the add",
        30,
        || net.admin.saved_epoch() == Some(1),
        || net.where_all(),
    );
    // What `status` and `doctor` say of the roster now (no "phase 3" left): each peer's
    // roster line, as the node admitted it, and the roster's epoch.
    until(
        "the admin's status shows the guest's roster line",
        60,
        || {
            let (_, out, _) = net.admin.ctl(&["status"]);
            out.contains("roster: role server, lease direct yes relayed yes")
                && out.contains("roster: a hub, lease")
        },
        || net.admin.ctl(&["status"]).1,
    );
    let (c, out, err) = net.admin.ctl(&["status"]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        !out.contains("phase 3") && !out.contains("static peer"),
        "{out}"
    );
    let (c, out, err) = net.admin.ctl(&["doctor"]);
    assert!(c == 0 || c == 1, "{out}{err}");
    assert!(!out.contains("phase 3"), "{out}");
    assert!(out.contains("ready; epoch 1"), "{out}");
    assert!(out.contains("admitted by the network's roster"), "{out}");

    // ---- `ping`, `connect` and `trace` name the joiner, a peer the roster admitted, by
    // its tunnel addresses and by its id's first digits, as they name a static peer (the
    // admin's daemon has none). The echoes are answered by the joiner's daemon.
    let joiner_id = hex::encode(&net.joiner.id);
    let prefix = joiner_id[..8].to_string();
    for name in ["198.18.0.177", "2001:2:0:4077::1", prefix.as_str()] {
        let (c, out, err) = net.admin.ctl(&["connect", name]);
        assert!(
            (c == 0 && out.contains(&format!("a handshake with {joiner_id} started")))
                || (c != 0 && err.contains(&format!("with {joiner_id} is already under way"))),
            "connect {name}: {c} {out}{err}"
        );
        let (c, out, err) = net.admin.ctl(&["trace", name, "--seconds", "1"]);
        assert_eq!(c, 0, "trace {name}: {out}{err}");
        assert!(out.contains("packet(s) shown"), "trace {name}: {out}");
    }
    // The first echoes may wait on the handshake: then every echo of each name is answered.
    until(
        "the joiner answers the admin's ping",
        30,
        || net.admin.ctl(&["ping", "198.18.0.177", "--count", "1"]).0 == 0,
        || net.admin.ctl(&["ping", "198.18.0.177", "--count", "1"]).1,
    );
    for name in ["198.18.0.177", "2001:2:0:4077::1", prefix.as_str()] {
        let (c, out, err) = net.admin.ctl(&["ping", name, "--count", "2"]);
        assert_eq!(c, 0, "ping {name}: {out}{err}");
        assert!(
            out.contains(&format!("ping {joiner_id} (198.18.0.177)")),
            "{out}"
        );
        for k in [1, 2] {
            assert!(out.contains(&format!("  echo {k}: ")), "ping {name}: {out}");
            assert!(
                !out.contains(&format!("  echo {k}: no reply")),
                "ping {name}: {out}"
            );
        }
    }
    // ---- Names: the admin's hosts file holds `<name>.k5net` for each member,
    // the guest that joined included, every line of its own kept before the block.
    let names_of = |m: &Machine| -> Vec<String> {
        let text = std::fs::read_to_string(m.hosts()).unwrap();
        assert!(
            text.starts_with(HOSTS),
            "{}: its own lines first:\n{text}",
            m.name
        );
        text.lines()
            .filter(|l| l.ends_with(".k5net"))
            .map(str::to_string)
            .collect()
    };
    until(
        "the admin's hosts file names the guest",
        30,
        || {
            names_of(&net.admin)
                .iter()
                .any(|l| l == "198.18.0.177 guest.k5net")
        },
        || format!("{:?}\n{}", names_of(&net.admin), net.where_all()),
    );
    let names = names_of(&net.admin);
    for name in ["alpha", "sig", "guest"] {
        assert_eq!(
            names
                .iter()
                .filter(|l| l.ends_with(&format!(" {name}.k5net")))
                .count(),
            2,
            "{name}: its IPv4 and its IPv6 line: {names:?}"
        );
    }
    assert!(
        names.iter().any(|l| l == "198.18.0.21 alpha.k5net"),
        "{names:?}"
    );
    assert_eq!(names.len(), 6, "the three members, no hub: {names:?}");

    // A name no peer has is still refused, with its reason.
    let (c, out, err) = net.admin.ctl(&["ping", "198.18.0.99"]);
    assert_ne!(c, 0, "{out}{err}");
    assert!(
        err.contains("no peer has the address 198.18.0.99"),
        "{out}{err}"
    );

    // ---- A lease change, built on the admin's own head, two tokens.
    let leases_out = desk(&net, "leases.approved");
    let (c, out, err) = net.admin.tool(&[
        "approve",
        "leases",
        "laptop=600",
        "--token",
        &t1,
        "--token",
        &t2,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("SETS leases: laptop 900 s → 600 s"), "{out}");
    let lease_entry = after(&out, "\nentry ").to_string();
    let (c, out, err) = net.admin.tool(&[
        "approve",
        "leases",
        "laptop=600",
        "--token",
        &t1,
        "--token",
        &t2,
        "--confirm",
        &lease_entry,
        "--out",
        &leases_out,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    // A removal at the same position is another body there: the note (control §5.1)
    // refuses to approve it.
    let (c, out, err) = net
        .admin
        .tool(&["approve", "remove", "guest", "--token", &t1]);
    assert_eq!(c, 0, "{out}{err}");
    let other_entry = after(&out, "\nentry ").to_string();
    let (c, _, err) = net.admin.tool(&[
        "approve",
        "remove",
        "guest",
        "--token",
        &t1,
        "--confirm",
        &other_entry,
        "--out",
        &desk(&net, "second.approved"),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("approved here already"), "{err}");
    assert!(!net.desk.join("second.approved").exists());
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{leases_out}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "the admin saved the lease change",
        30,
        || net.admin.saved_epoch() == Some(2),
        || net.where_all(),
    );

    // ---- Access rules changed through two approvals, judged on real packets: a UDP flow
    // from the admin to the guest at port 5353 runs under `any any any`; with that rule
    // removed it stops (the admin's daemon refuses it); with `member:alpha member:guest
    // udp 5353` added it runs again, and port 5354, in no rule, does not.
    assert!(
        udp_reaches(&net.admin, &net.joiner, 5353, 30),
        "under any any any, no UDP packet from the admin reached the guest\n{}",
        net.where_all()
    );
    let any_any = std::fs::read(net.admin.dir.join("state"))
        .ok()
        .and_then(|b| files::read_state(&P, &b).ok())
        .and_then(|s| Roster::restore(&P, &s, None).ok())
        .map(|m| m.log().state().rules.clone())
        .unwrap();
    assert_eq!(any_any.len(), 1);
    let (t1s, t2s) = (t1.as_str(), t2.as_str());
    // The remove: the block after it is empty.
    approve_rules(
        &net,
        [t1s, t2s],
        "remove",
        "any any any",
        3,
        &tools::rules_fp(&P, &[]),
    );
    assert!(
        !udp_reaches(&net.admin, &net.joiner, 5353, 5),
        "with no rule, a UDP packet from the admin reached the guest"
    );
    // A rule the block does not hold is refused before anything is shown.
    let (c, out, err) = net.admin.tool(&[
        "approve",
        "rules",
        "remove",
        "any any any",
        "--token",
        t1s,
        "--token",
        t2s,
    ]);
    assert_eq!(c, 1, "{out}{err}");
    assert!(
        err.contains("not in the rules") && out.is_empty(),
        "{out}{err}"
    );
    // The add: written as network.conf writes it, the members by their roster names.
    let st = Roster::restore(
        &P,
        &files::read_state(&P, &std::fs::read(net.admin.dir.join("state")).unwrap()).unwrap(),
        None,
    )
    .unwrap()
    .log()
    .state()
    .clone();
    let peer = |n: &str| {
        st.members
            .iter()
            .find(|m| tools::name_text(&m.name) == n)
            .unwrap()
            .peer_id
    };
    let added = k5control::state::Rule {
        from_kind: 2,
        from: peer("alpha"),
        to_kind: 2,
        to: peer("guest"),
        proto: 17,
        port_lo: 5353,
        port_hi: 5353,
    };
    approve_rules(
        &net,
        [t1s, t2s],
        "add",
        "member:alpha member:guest udp 5353",
        4,
        &tools::rules_fp(&P, std::slice::from_ref(&added)),
    );
    assert!(
        udp_reaches(&net.admin, &net.joiner, 5353, 30),
        "with the rule added, no UDP packet from the admin reached the guest at 5353\n{}",
        net.where_all()
    );
    assert!(
        !udp_reaches(&net.admin, &net.joiner, 5354, 5),
        "a UDP packet to port 5354, in no rule, reached the guest"
    );

    // ---- A removal: one token for an ordinary member, two for an admin's machine.
    let (c, out, err) = net
        .admin
        .tool(&["approve", "remove", "alpha", "--token", &t1]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("needs 2 token approvals"), "{out}");
    let (c, out, err) = net
        .admin
        .tool(&["approve", "remove", "guest", "--token", &t1]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("REMOVES guest (server"), "{out}");
    assert!(out.contains("needs 1 token approval "), "{out}");
    let remove_entry = after(&out, "\nentry ").to_string();
    let remove_out = desk(&net, "remove.approved");
    let (c, out, err) = net.admin.tool(&[
        "approve",
        "remove",
        "guest",
        "--token",
        &t1,
        "--confirm",
        &remove_entry,
        "--out",
        &remove_out,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{remove_out}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "the hubs and the admin saved the removal",
        30,
        || {
            net.admin.saved_epoch() == Some(5)
                && net.hub_a.saved_epoch() == Some(5)
                && net.hub_b.saved_epoch() == Some(5)
        },
        || net.where_all(),
    );
    // ---- Names: the removed guest's lines go; the owner's lines stay.
    until(
        "the admin's hosts file no longer names the guest",
        30,
        || {
            !names_of(&net.admin)
                .iter()
                .any(|l| l.contains("guest.k5net"))
        },
        || format!("{:?}", names_of(&net.admin)),
    );
    assert_eq!(names_of(&net.admin).len(), 4, "alpha and sig");
    // With both hubs down, the admin restarts on a hosts file that lost its block: the
    // block is written again from its own saved roster.
    net.hub_a.stop();
    net.hub_b.stop();
    net.admin.stop();
    std::fs::write(net.admin.hosts(), HOSTS).unwrap();
    net.admin.start();
    until(
        "with every hub down, the admin's hosts file names the members again",
        30,
        || names_of(&net.admin).len() == 4,
        || format!("{:?}", names_of(&net.admin)),
    );
    let (_, doctor, _) = net.admin.ctl(&["doctor"]);
    assert!(
        doctor.contains("2 name(s) <name>.k5net in"),
        "doctor's names line:\n{doctor}"
    );
    net.end();
}

/// Entry 0 made by both tokens, co-signed by the signer and started on the hubs and the
/// admin's machine, every configuration given the network's id (the refusals on the way
/// are the first test's): the network's id.
/// An IPv4 UDP packet from `src` to `dst`, port `dport`, its checksums made.
fn udp4(src: [u8; 4], dst: [u8; 4], dport: u16) -> Vec<u8> {
    let payload = [0x5Au8; 32];
    let len = 20 + 8 + payload.len();
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p.extend_from_slice(&40_000u16.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&payload);
    common::fix(&mut p);
    p
}

/// Hands `from` UDP packets to `to`'s address at `port`, for up to `secs` seconds, and
/// says whether one reached `to`'s interface (each packet a new datagram of one flow).
fn udp_reaches(from: &Machine, to: &Machine, port: u16, secs: u64) -> bool {
    let (src, dst) = (v4_of(from.address), v4_of(to.address));
    to.udp_written();
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        from.inject(&udp4(src, dst, port));
        std::thread::sleep(Duration::from_millis(100));
        if to.udp_written().contains(&port) {
            return true;
        }
    }
    false
}

fn v4_of(a: &str) -> [u8; 4] {
    a.parse::<std::net::Ipv4Addr>().unwrap().octets()
}

/// One rules change, two tokens: shown (the rule in full, the block's fingerprint after
/// it), approved with `--confirm`, published, and saved by `wait_for` at `epoch`.
fn approve_rules(net: &Net, t: [&str; 2], how: &str, rule: &str, epoch: u64, after_fp: &str) {
    let base = [
        "approve", "rules", how, rule, "--token", t[0], "--token", t[1],
    ];
    let (c, out, err) = net.admin.tool(&base);
    assert_eq!(c, 0, "{out}{err}");
    let verb = if how == "add" { "ADDS" } else { "REMOVES" };
    assert!(out.contains(&format!("  {verb} access rule ")), "{out}");
    assert!(
        out.contains(&format!("fingerprint {after_fp}\n")),
        "no fingerprint {after_fp} after the change: {out}"
    );
    assert!(out.contains("needs 2 token approvals"), "{out}");
    let entry = after(&out, "\nentry ").to_string();
    let file = desk(net, &format!("rules{epoch}.approved"));
    let mut words = base.to_vec();
    words.extend(["--confirm", &entry, "--out", &file]);
    let (c, out, err) = net.admin.tool(&words);
    assert_eq!(c, 0, "{out}{err}");
    let (c, out, err) = net.admin.ctl(&["publish", "23", &format!("{file}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        &format!("the admin and the guest saved the rules change at epoch {epoch}"),
        30,
        || net.admin.saved_epoch() == Some(epoch) && net.joiner.saved_epoch() == Some(epoch),
        || net.where_all(),
    );
}

fn founded(net: &Net) -> [u8; 32] {
    let (conf, t1, t2) = (desk(net, "network.conf"), desk(net, "t1"), desk(net, "t2"));
    let approved = desk(net, "lab.entry0.approved");
    let (c, out, err) = net.admin.tool(&[
        "network", "create", &conf, "--token", &t1, "--token", &t2, "--out", &approved,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    let network: [u8; 32] = hex::decode(after(&out, "network lab: id ")).unwrap();
    for m in net.all() {
        m.write_config(&network);
    }
    let entry0 = desk(net, "lab.entry0");
    let (c, out, err) = net
        .signer
        .tool(&["network", "cosign", &approved, "--out", &entry0]);
    assert_eq!(c, 0, "{out}{err}");
    for m in [&net.hub_a, &net.hub_b, &net.admin] {
        let (c, out, err) = m.tool(&["network", "start", &entry0]);
        assert_eq!(c, 0, "{}: {out}{err}", m.name);
    }
    network
}

/// The log goes to memory while a test reads it, and back to standard error after.
struct Captured;

impl Captured {
    fn on() -> Captured {
        k5net_daemon::log::capture(true);
        let _ = k5net_daemon::log::take();
        Captured
    }
}

impl Drop for Captured {
    fn drop(&mut self) {
        k5net_daemon::log::capture(false);
    }
}

/// What one run of hub A and the signer alone showed.
struct SignerRun {
    caught_up: Option<Duration>,
    hub_refused: u64,
    signer_refused: u64,
    lines: Vec<String>,
    hub_a: String,
    where_all: String,
}

/// Hub A and the signer alone, the signer's socket seen at `signer_at`, for at most
/// `window`: when the signer caught up, if it did; each one's path requests refused
/// (paths §2); and what the log said meanwhile.
/// Feature `dev-shared-clock`: `clock::advance_shared` moves every daemon's clock in the
/// process at once, the control plane's included: a day on, each control thread reads a
/// day on (the hook a test past a hold's end uses).
#[cfg(feature = "dev-shared-clock")]
#[test]
fn the_shared_clock_moves_every_daemons_clock_at_once() {
    let mut net = machines_with_signer_at("198.19.0.23:4000");
    founded(&net);
    net.hub_a.start();
    net.signer.start();
    let clock = |m: &Machine| m.daemon().node_view().map_or(0, |v| v.clock_ms);
    until(
        "both control threads have read their clocks",
        30,
        || clock(&net.hub_a) > 0 && clock(&net.signer) > 0,
        || net.where_all(),
    );
    let before = [clock(&net.hub_a), clock(&net.signer)];
    let day_ms = 86_400_000;
    k5net_daemon::clock::advance_shared(Duration::from_millis(day_ms));
    let process = k5net_daemon::clock::Clock::process().now_ms();
    assert!(
        process >= day_ms,
        "the process's clock did not move: {process}"
    );
    until(
        "both control threads read the clock a day on",
        30,
        || clock(&net.hub_a) >= before[0] + day_ms && clock(&net.signer) >= before[1] + day_ms,
        || net.where_all(),
    );
}

fn hub_a_and_the_signer(signer_at: &str, window: Duration) -> SignerRun {
    let mut net = machines_with_signer_at(signer_at);
    founded(&net);
    let _ = k5net_daemon::log::take();
    let t0 = Instant::now();
    net.hub_a.start();
    net.signer.start();
    let mut caught_up = None;
    while t0.elapsed() < window {
        if net.signer.status().contains("caught up: true") {
            caught_up = Some(t0.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let refused = |m: &Machine| {
        m.daemon()
            .live()
            .expect("running")
            .observer
            .path_stats()
            .0
            .request_refused
    };
    let run = SignerRun {
        caught_up,
        hub_refused: refused(&net.hub_a),
        signer_refused: refused(&net.signer),
        lines: k5net_daemon::log::take(),
        hub_a: hex::encode(&net.hub_a.id),
        where_all: net.where_all(),
    };
    net.end();
    run
}

/// paths §2 on a hub's host: a path request from one of a machine's own
/// addresses is never answered, so a signer whose socket is seen at hub A's IP (hub A's
/// host, the TEST stage's first layout) never validates a path to it and never catches
/// up, the refusals are counted, and the signer's daemon says why
/// (`hub-on-own-address`). The control: the same two machines, the signer at an address
/// of its own, catch up with no refusal and no such line. Hub B is never started, so hub
/// A is the signer's only way.
#[test]
fn a_signer_at_a_hubs_address_never_catches_up_and_says_why() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _log = Captured::on();
    let own = hub_a_and_the_signer("198.19.0.23:4000", Duration::from_secs(90));
    let took = own.caught_up.unwrap_or_else(|| {
        panic!(
            "the control: the signer at its own address did not catch up in 90 s\n{}\n{}",
            own.where_all,
            own.lines.join("\n")
        )
    });
    assert_eq!(
        (own.hub_refused, own.signer_refused),
        (0, 0),
        "the control: a path request refused\n{}",
        own.where_all
    );
    assert!(
        !own.lines.iter().any(|l| l.contains("hub-on-own-address")),
        "the control: {:?}",
        own.lines
    );

    // At hub A's IP, for three times as long as the control took and at least 30 s.
    let window = (took * 3).max(Duration::from_secs(30));
    let at_hub = hub_a_and_the_signer("198.19.0.1:4000", window);
    assert_eq!(
        at_hub.caught_up, None,
        "the signer on hub A's IP caught up\n{}",
        at_hub.where_all
    );
    assert!(
        at_hub.hub_refused > 0,
        "hub A refused no path request from its own IP (signer: {})\n{}",
        at_hub.signer_refused,
        at_hub.where_all
    );
    let said = format!("event=hub-on-own-address hub={}", at_hub.hub_a);
    assert!(
        at_hub.lines.iter().any(|l| l.contains("level=warn")
            && l.contains(&said)
            && l.contains("addr=198.19.0.1:5000")),
        "no {said} addr=198.19.0.1:5000 in the log:\n{}",
        at_hub.lines.join("\n")
    );
}

// ---------------------------------------------------------------------------------------
// A real network: two approvers, both needed for a routine change.

/// The approver Macs' keys, as software P-256 keys (tests only; a real approver's is in
/// its Mac's Secure Enclave, k5-enclave): each signs a `Prepared` digest, `s` in the
/// lower half, and every signature made is counted.
struct Soft {
    keys: Vec<(&'static str, u8)>,
    signed: std::rc::Rc<std::cell::Cell<usize>>,
}

struct SoftKey {
    key: p256::ecdsa::SigningKey,
    signed: std::rc::Rc<std::cell::Cell<usize>>,
    /// Refuses every signature, as a cancelled Touch ID does (`<name>-cancels`).
    refuse: bool,
}

fn soft_record(seed: u8) -> [u8; 34] {
    let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let mut r = [0u8; 34];
    r[0] = 2;
    r[1..].copy_from_slice(key.verifying_key().to_sec1_point(true).as_bytes());
    r
}

impl approver::ApprovalKey for SoftKey {
    fn record(&self) -> [u8; 34] {
        let mut r = [0u8; 34];
        r[0] = 2;
        r[1..].copy_from_slice(self.key.verifying_key().to_sec1_point(true).as_bytes());
        r
    }

    fn sign(&self, prepared: &approver::Prepared) -> Result<[u8; 64], tools::Fail> {
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        if self.refuse {
            return Err(tools::Fail::no(
                "Touch ID was cancelled or did not match: nothing was signed",
            ));
        }
        let s: p256::ecdsa::Signature = self.key.sign_prehash(prepared.digest()).unwrap();
        self.signed.set(self.signed.get() + 1);
        let mut out = [0u8; 64];
        out.copy_from_slice(&s.normalize_s().to_bytes());
        Ok(out)
    }
}

impl approver::KeySource for Soft {
    fn open(&self, _dir: &Path, name: &str) -> Result<Box<dyn approver::ApprovalKey>, tools::Fail> {
        let (base, refuse) = match name.strip_suffix("-cancels") {
            Some(b) => (b, true),
            None => (name, false),
        };
        let (_, seed) = self
            .keys
            .iter()
            .find(|(n, _)| *n == base)
            .ok_or_else(|| tools::Fail::no(format!("no approver {name}")))?;
        Ok(Box::new(SoftKey {
            key: p256::ecdsa::SigningKey::from_slice(&[*seed; 32]).unwrap(),
            signed: std::rc::Rc::clone(&self.signed),
            refuse,
        }))
    }
}

/// `k5net approve …` on machine `m`, its keys from `soft`.
fn approve_on(m: &Machine, soft: &Soft, words: &[&str]) -> (i32, String, String) {
    // `run` takes what follows `approve`.
    let words = words.strip_prefix(&["approve"]).unwrap_or(words);
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
    args.push("--config".into());
    args.push(m.conf_str());
    let mut out = Vec::new();
    let (code, err) = match tools::approve::run(&P, &args, &mut out, soft) {
        Ok(()) => (0, String::new()),
        Err(f) => (f.code, f.msg),
    };
    (code, String::from_utf8(out).unwrap(), err)
}

/// The machines of [`machines`], with a real network's configuration: two approvers
/// (`approver` lines, their record files on the desk), both needed for a routine change,
/// and no token.
fn machines_with_approvers() -> (Net, Soft) {
    let net = machines();
    let soft = Soft {
        keys: vec![("alice", 0x51), ("bob", 0x52)],
        signed: std::rc::Rc::new(std::cell::Cell::new(0)),
    };
    for (name, seed) in &soft.keys {
        std::fs::write(
            net.desk.join(format!("{name}.record")),
            approver::record_text(
                name,
                &soft_record(*seed),
                approver::ACCESS_TOUCH_ID_OR_PASSWORD,
            ),
        )
        .unwrap();
    }
    let text = std::fs::read_to_string(net.desk.join("network.conf")).unwrap();
    let real: String = text
        .lines()
        .filter(|l| !l.starts_with("token ") && *l != "test-network yes")
        .map(|l| format!("{l}\n"))
        .collect::<String>()
        + &format!(
            "approver alice.record {}\napprover bob.record {}\n",
            tools::key_fp(&P, &soft_record(0x51)),
            tools::key_fp(&P, &soft_record(0x52))
                .to_uppercase()
                .replace('-', " ")
        );
    std::fs::write(net.desk.join("approvers.conf"), real).unwrap();
    (net, soft)
}

/// A real network of two approver Macs (software keys here), made, started and changed
/// by its tools and run by real daemons: entry 0 is approved on each approver in turn
/// (a `.partial`, then the approved entry 0); a forged or moved approval on a `.partial`
/// is refused before anything is shown or signed; no machine gets the test-network mark;
/// and a lease change (routine: both approvers) with ONE approval is refused by every
/// kind of machine (the signer co-signs nothing; a hub and the admin's machine refuse it
/// even co-signed), while the same body with both is accepted by all.
#[test]
fn a_real_network_of_two_approvers_takes_both_for_a_routine_change() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut net, soft) = machines_with_approvers();
    let conf = desk(&net, "approvers.conf");

    // ---- `network create`: entry 0 with no approval; key files are refused.
    let (c, _, err) = net.admin.tool(&[
        "network",
        "create",
        &conf,
        "--token",
        &desk(&net, "t1"),
        "--out",
        &desk(&net, "x.entry0"),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("never by token key files"), "{err}");
    // Control §1 (draft 117, CN178): bob's fingerprint typed on alice's line, and a line
    // with none: refused, nothing built, and neither value shown.
    let text = std::fs::read_to_string(&conf).unwrap();
    let (fa, fb) = (
        tools::key_fp(&P, &soft_record(0x51)),
        tools::key_fp(&P, &soft_record(0x52)),
    );
    let swapped = text.replace(
        &format!("approver alice.record {fa}"),
        &format!("approver alice.record {fb}"),
    );
    let none = text.replace(
        &format!("approver alice.record {fa}"),
        "approver alice.record",
    );
    for (name, body, want) in [
        ("swapped.conf", swapped, "is not this record's"),
        ("none.conf", none, "a fingerprint is needed"),
    ] {
        std::fs::write(net.desk.join(name), body).unwrap();
        let (c, out, err) = net.admin.tool(&[
            "network",
            "create",
            &desk(&net, name),
            "--out",
            &desk(&net, "x.entry0"),
        ]);
        assert_eq!(c, 1, "{name}: {out}{err}");
        assert!(err.contains(want), "{name}: {err}");
        assert!(
            !format!("{out}{err}").contains(&fa) && !format!("{out}{err}").contains(&fb),
            "{name}: a fingerprint was shown at a refusal: {out}{err}"
        );
        assert!(!net.desk.join("x.entry0").exists());
    }
    let unapproved = desk(&net, "lab.entry0.unapproved");
    let (c, out, err) = net
        .admin
        .tool(&["network", "create", &conf, "--out", &unapproved]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(!out.contains(tools::BANNER), "{out}");
    // Listed, and only now shown, by the fingerprint that was typed.
    assert!(out.contains(&fa) && out.contains(&fb), "{out}");
    let create_screen = out.clone();
    let network: [u8; 32] = hex::decode(after(&out, "network lab: id ")).unwrap();
    let e0 = SignedEntry::decode(&std::fs::read(&unapproved).unwrap()).unwrap();
    assert!(e0.approvals.is_empty());
    let Ok(Change::Birth(st)) = e0.body.change(&P) else {
        panic!("a birth")
    };
    assert_eq!(st.admin.len(), 2);
    assert!(st.admin.iter().all(|r| r[0] == 2));
    assert_eq!(st.policy.routine_need, 2);

    // ---- Entry 0 on each approver in turn: shown whole, then signed.
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", &unapproved, "--approver", "alice"],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("entry 0: the birth of a network"), "{out}");
    assert!(out.contains("member alpha (admin) 198.18.0.21"), "{out}");
    // The approver's screen is the maker's, line for line, its own key marked.
    let described = create_screen.split("\n\n").next().unwrap();
    for line in described.lines().filter(|l| l.starts_with("  ")) {
        let mine = line.contains(&fa) && line.contains("key ");
        assert!(
            out.contains(line) || (mine && out.contains(&format!("{line} THIS DEVICE"))),
            "the maker's line is not on the approver's screen: {line}\n{out}"
        );
    }
    assert!(out.contains("nothing was signed"), "{out}");
    assert_eq!(soft.signed.get(), 0);
    let id = hex::encode(&network);
    let partial = desk(&net, "lab.entry0.partial");
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &[
            "approve",
            &unapproved,
            "--approver",
            "alice",
            "--confirm",
            &id,
            "--out",
            &partial,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains("approved by 1 of its 2 approval keys"),
        "{out}"
    );
    assert_eq!(soft.signed.get(), 1);
    assert_eq!(mode(Path::new(&partial)), 0o600);
    let p0 = SignedEntry::decode(&std::fs::read(&partial).unwrap()).unwrap();
    p0.verify_approvals(&P, &st.admin)
        .expect("alice's approval over entry 0");
    // A forged approval on the .partial (one bit of alice's signature), and one alice made
    // over another body: bob is shown nothing and asked nothing.
    let Approval::Indexed(ai, asig) = p0.approvals[0] else {
        panic!("indexed")
    };
    let mut forged = asig;
    forged[5] ^= 1;
    let mut other = (*st).clone();
    other.leases[3] = 600;
    let other_digest = tools::network::birth_body(&P, &other).approval_digest(&P);
    let moved = {
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        let k = p256::ecdsa::SigningKey::from_slice(&[0x51; 32]).unwrap();
        let s: p256::ecdsa::Signature = k.sign_prehash(&other_digest).unwrap();
        let mut b = [0u8; 64];
        b.copy_from_slice(&s.normalize_s().to_bytes());
        b
    };
    for (name, sig) in [("forged.partial", forged), ("moved.partial", moved)] {
        let mut e = p0.clone();
        e.approvals = vec![Approval::Indexed(ai, sig)];
        let path = desk(&net, name);
        std::fs::write(&path, e.encode()).unwrap();
        let (c, out, err) = approve_on(
            &net.admin,
            &soft,
            &[
                "approve",
                &path,
                "--approver",
                "bob",
                "--confirm",
                &id,
                "--out",
                &desk(&net, "bad.approved"),
            ],
        );
        assert_eq!(c, 1, "{name}: {out}{err}");
        assert!(
            err.contains("does not verify over this body"),
            "{name}: {err}"
        );
        assert!(out.is_empty(), "{name}: shown before the check: {out}");
        assert_eq!(soft.signed.get(), 1, "{name}: bob signed");
        assert!(!net.desk.join("bad.approved").exists());
    }
    // Alice again on her own .partial: nothing left for her to sign.
    let (c, _, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", &partial, "--approver", "alice"],
    );
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("own approval already"), "{err}");
    let approved = desk(&net, "lab.entry0.approved");
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &[
            "approve",
            &partial,
            "--approver",
            "bob",
            "--confirm",
            &id,
            "--out",
            &approved,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("approved by all 2 approval keys"), "{out}");
    assert_eq!(soft.signed.get(), 2);
    for m in net.all() {
        m.write_config(&network);
    }

    // ---- Co-signed and started: no machine is marked a test network.
    let entry0 = desk(&net, "lab.entry0");
    let (c, out, err) = net
        .signer
        .tool(&["network", "cosign", &approved, "--out", &entry0]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(!out.contains(tools::BANNER), "{out}");
    for m in [&net.hub_a, &net.hub_b, &net.admin] {
        let (c, out, err) = m.tool(&["network", "start", &entry0]);
        assert_eq!(c, 0, "{}: {out}{err}", m.name);
    }
    for m in [&net.hub_a, &net.hub_b, &net.signer, &net.admin] {
        assert!(!m.dir.join(TEST_NETWORK_FILE).exists(), "{}", m.name);
    }
    // Key files are refused here: this is no test network.
    let (c, _, err) = net.admin.tool(&[
        "approve",
        "leases",
        "laptop=600",
        "--token",
        &desk(&net, "t1"),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("test network only"), "{err}");

    // An invite (control §1: its name, role, addresses, life, nonce): the screen is printed
    // BEFORE the Touch ID prompt; a cancelled Touch ID signs and writes nothing.
    let args: Vec<String> = [
        "guest",
        "--approver",
        "alice-cancels",
        "--network",
        &conf,
        "--out",
        net.desk.to_str().unwrap(),
        "--config",
        &net.admin.conf_str(),
    ]
    .iter()
    .map(|w| (*w).to_string())
    .collect();
    let mut out = Vec::new();
    let r = tools::invite::run(&P, &args, &mut out, &soft);
    let out = String::from_utf8(out).unwrap();
    let err = r.expect_err("a cancelled Touch ID").msg;
    assert!(err.contains("cancelled"), "{err}");
    assert!(out.contains("an invite for guest (server)"), "{out}");
    assert!(
        out.contains(", nonce ") && out.contains(" (fingerprint "),
        "{out}"
    );
    assert!(!out.contains("approved; written"), "{out}");
    assert!(!net.desk.join("guest.invite-request").exists());
    assert!(!net.desk.join("guest.code").exists());

    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
    ] {
        m.start();
    }
    until(
        "the hubs, the signer and the admin run, and the signer caught up",
        90,
        || {
            net.hub_a.ready()
                && net.hub_b.ready()
                && net.signer.ready()
                && net.admin.ready()
                && net.signer.status().contains("caught up: true")
        },
        || net.where_all(),
    );

    // ---- A lease change: alice alone, then the one-approval entry everywhere.
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", "leases", "laptop=600", "--approver", "alice"],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("needs 2 token approvals"), "{out}");
    let lease_entry = after(&format!("\n{out}"), "\nentry ").to_string();
    let lease_partial = desk(&net, "leases.partial");
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &[
            "approve",
            "leases",
            "laptop=600",
            "--approver",
            "alice",
            "--confirm",
            &lease_entry,
            "--out",
            &lease_partial,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("approved by 1 of the 2 it needs"), "{out}");
    let one = SignedEntry::decode(&std::fs::read(&lease_partial).unwrap()).unwrap();
    assert_eq!(one.approvals.len(), 1);
    // To the signer, as a SUBMIT: it co-signs nothing.
    let one_submit = desk(&net, "one.submit");
    std::fs::write(
        &one_submit,
        k5control::frames::Frame::Submit(one.encode()).encode().1,
    )
    .unwrap();
    let (c, out, err) = net.admin.ctl(&["publish", "23", &one_submit]);
    assert_eq!(c, 0, "{out}{err}");
    // Co-signed by the signer's key here, given to a hub and to the admin's machine:
    // each refuses it.
    let signer_key = {
        let key = k5net_daemon::node::run::read_signing_key(
            &net.signer.dir.join("keys"),
            k5net_daemon::node::KeyKind::Signer,
        )
        .unwrap();
        let seed: [u8; 32] = key.bytes().try_into().unwrap();
        HybridSecret::from_seed(&P, &seed).unwrap()
    };
    let mut forced = one.clone();
    forced.cosign = Some(
        signer_key
            .sign(
                b"k5r cosign",
                &forced.cosign_object(),
                Rnd::fresh(&mut tools::Os),
            )
            .unwrap(),
    );
    let forced_file = desk(&net, "one.cosigned");
    let messages = k5control::file::export_entry(&P, &forced.encode()).unwrap();
    std::fs::write(&forced_file, k5control::file::write(&messages).unwrap()).unwrap();
    for m in [&net.hub_a, &net.admin] {
        let (c, out, err) = m.ctl(&["import", &forced_file]);
        assert_eq!(c, 0, "{}: {out}{err}", m.name);
    }
    // For ten seconds no machine moves (the signer's co-signature, had it made one,
    // would reach them all within that).
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        for m in [&net.hub_a, &net.hub_b, &net.signer, &net.admin] {
            assert_eq!(
                m.saved_epoch(),
                Some(0),
                "{} accepted a routine change with one approval of two\n{}",
                m.name,
                net.where_all()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // ---- Bob adds his: the same body with both approvals, accepted by all.
    let leases_out = desk(&net, "leases.approved");
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &[
            "approve",
            &lease_partial,
            "--approver",
            "bob",
            "--confirm",
            &lease_entry,
            "--out",
            &leases_out,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("approved by 2 tokens"), "{out}");
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{leases_out}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "every machine saved the lease change with both approvals",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.signer, &net.admin]
                .iter()
                .all(|m| m.saved_epoch() == Some(1))
        },
        || net.where_all(),
    );
    for m in [&net.hub_a, &net.hub_b, &net.signer, &net.admin] {
        let bytes = std::fs::read(m.dir.join("state")).unwrap();
        let saved = files::read_state(&P, &bytes).unwrap();
        let roster = Roster::restore(&P, &saved, None).unwrap();
        let head =
            SignedEntry::decode(&roster.log().entry_bytes(&roster.log().head()).unwrap()).unwrap();
        assert_eq!(head.approvals.len(), 2, "{}: the head's approvals", m.name);
        assert_eq!(roster.log().state().leases[3], 600, "{}", m.name);
    }
    net.end();
}

// ---------------------------------------------------------------------------------------
// The re-root tool (control §4.3, §5.6): a real network of two approvers, a held re-root
// and its veto, a veto left out, and an approver replaced.

/// The roster a machine saved (what the tools read).
fn roster_of(m: &Machine) -> Roster {
    let bytes = std::fs::read(m.dir.join("state")).unwrap();
    let saved = files::read_state(&P, &bytes).unwrap();
    Roster::restore(&P, &saved, None).unwrap()
}

/// `k5net veto …` on machine `m`, its keys from `soft`.
fn veto_on(m: &Machine, soft: &Soft, words: &[&str]) -> (i32, String, String) {
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
    args.push("--config".into());
    args.push(m.conf_str());
    let mut out = Vec::new();
    let (code, err) = match tools::reroot::veto(&P, &args, &mut out, soft) {
        Ok(()) => (0, String::new()),
        Err(f) => (f.code, f.msg),
    };
    (code, String::from_utf8(out).unwrap(), err)
}

/// The `held re-root …` lines of a machine's status.
fn held_lines(m: &Machine) -> Vec<String> {
    m.status()
        .lines()
        .filter(|l| l.starts_with("held re-root "))
        .map(str::to_string)
        .collect()
}

/// The value after `what` in a status, read as a number up to the first non-digit.
fn number_after(text: &str, what: &str) -> Option<u64> {
    let at = text.find(what)? + what.len();
    let digits: String = text[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Entry 0 of [`machines_with_approvers`]'s network, approved on alice's and bob's keys,
/// co-signed and started on the hubs and the admin's machine: the network's id.
fn founded_by_approvers(net: &Net, soft: &Soft) -> [u8; 32] {
    let conf = desk(net, "approvers.conf");
    let unapproved = desk(net, "lab.entry0.unapproved");
    let (c, out, err) = net
        .admin
        .tool(&["network", "create", &conf, "--out", &unapproved]);
    assert_eq!(c, 0, "{out}{err}");
    let network: [u8; 32] = hex::decode(after(&out, "network lab: id ")).unwrap();
    let id = hex::encode(&network);
    let partial = desk(net, "lab.entry0.partial");
    let approved = desk(net, "lab.entry0.approved");
    for (file, name, out_file) in [
        (&unapproved, "alice", &partial),
        (&partial, "bob", &approved),
    ] {
        let (c, out, err) = approve_on(
            &net.admin,
            soft,
            &[
                "approve",
                file,
                "--approver",
                name,
                "--confirm",
                &id,
                "--out",
                out_file,
            ],
        );
        assert_eq!(c, 0, "{name}: {out}{err}");
    }
    for m in net.all() {
        m.write_config(&network);
    }
    let entry0 = desk(net, "lab.entry0");
    let (c, out, err) = net
        .signer
        .tool(&["network", "cosign", &approved, "--out", &entry0]);
    assert_eq!(c, 0, "{out}{err}");
    for m in [&net.hub_a, &net.hub_b, &net.admin] {
        let (c, out, err) = m.tool(&["network", "start", &entry0]);
        assert_eq!(c, 0, "{}: {out}{err}", m.name);
    }
    network
}

/// The re-root tool through real daemons (control §4.3, §5.6; §1's enrolment, draft 117):
/// - a plan's new key is refused with its birth fingerprint, with one character wrong and
///   with none, and neither value is shown (CN178 (f));
/// - one approval alone (`--held`): every machine holds it and shows it with the time
///   left, the signer co-signs no ordinary entry meanwhile (`SUBMIT_RESULT` 9); bob
///   cannot veto his own key; his veto of alice's key drops it on every machine, and it is
///   refused when offered again;
/// - a re-root that keeps both keys of that veto and leaves it out is refused by the
///   approver's tool and by the signer (`SUBMIT_RESULT` 3);
/// - carol's key replaces bob's: carol cannot approve the re-root that adds her; alice and
///   bob approve it, every machine applies it at once, the veto ends with bob's key, time
///   is set and the signer's heartbeat follows; then carol and alice approve an ordinary
///   entry, and bob's key is refused.
#[test]
fn a_reroot_replaces_an_approver_and_a_held_one_is_vetoed() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut net, mut soft) = machines_with_approvers();
    soft.keys.push(("carol", 0x53));
    let network = founded_by_approvers(&net, &soft);
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
    ] {
        m.start();
    }
    let (hub_a, hub_b) = (hex::encode(&net.hub_a.id), hex::encode(&net.hub_b.id));
    until(
        "the signer caught up and the admin's daemon has both hubs' HEADs",
        90,
        || {
            let s = net.admin.status();
            net.signer.status().contains("caught up: true")
                && s.contains(&format!("hub head {hub_a}"))
                && s.contains(&format!("hub head {hub_b}"))
        },
        || net.where_all(),
    );
    let (alice, bob, carol) = (soft_record(0x51), soft_record(0x52), soft_record(0x53));
    let (fa, fb) = (tools::key_fp(&P, &alice), tools::key_fp(&P, &bob));
    let fc_net = tools::key_fp_under(&P, &network, &carol);
    let fc_birth = tools::key_fp(&P, &carol);
    std::fs::write(
        net.desk.join("carol.record"),
        approver::record_text("carol", &carol, approver::ACCESS_TOUCH_ID_OR_PASSWORD),
    )
    .unwrap();

    // ---- The fingerprint (CN178 (f)): refused, nothing built, neither value shown.
    let mut wrong = fc_net.clone().into_bytes();
    wrong[3] = if wrong[3] == b'a' { b'b' } else { b'a' };
    let wrong = String::from_utf8(wrong).unwrap();
    for (name, typed, want) in [
        ("birth.plan", fc_birth.as_str(), "is not this record's"),
        ("wrong.plan", wrong.as_str(), "is not this record's"),
        ("none.plan", "", "a fingerprint is needed"),
    ] {
        std::fs::write(
            net.desk.join(name),
            format!("approver add carol.record {typed}\napprover drop {fb}\n"),
        )
        .unwrap();
        let (c, out, err) = net.admin.tool(&["reroot", "build", &desk(&net, name)]);
        assert_eq!(c, 1, "{name}: {out}{err}");
        assert!(err.contains(want), "{name}: {err}");
        for shown in [&fc_net, &fc_birth] {
            assert!(
                !format!("{out}{err}").contains(shown.as_str()),
                "{name}: {shown} shown at a refusal: {out}{err}"
            );
        }
    }

    // ---- One approval alone: held everywhere, then vetoed.
    std::fs::write(net.desk.join("hold.plan"), "hold-one 172800\n").unwrap();
    let held_file = desk(&net, "hold.unapproved");
    let (c, out, err) = net.admin.tool(&[
        "reroot",
        "build",
        &desk(&net, "hold.plan"),
        "--out",
        &held_file,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains(&format!("hub {hub_a}: head ")), "{out}");
    assert!(out.contains("CHANGES THE APPROVAL POLICY"), "{out}");
    let held_id = after(&out, "RE-ROOT entry ").to_string();
    let held_out = desk(&net, "hold.approved");
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &[
            "approve",
            &held_file,
            "--approver",
            "alice",
            "--held",
            "--confirm",
            &held_id,
            "--out",
            &held_out,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains("ONE APPROVAL ALONE: HELD for 86400 s"),
        "{out}"
    );
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{held_out}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "every machine holds the re-root, with its time left",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.signer, &net.admin]
                .iter()
                .all(|m| {
                    held_lines(m).iter().any(|l| {
                        l.starts_with(&format!("held re-root {held_id} left "))
                            && number_after(l, " left ").is_some_and(|s| s > 0 && s <= 86_400)
                    })
                })
        },
        || net.where_all(),
    );
    for m in [&net.hub_a, &net.hub_b, &net.admin] {
        assert!(
            m.alarms().iter().any(|a| a.contains("a re-root is held")),
            "{}: {:?}",
            m.name,
            m.alarms()
        );
    }
    // Meanwhile the signer co-signs no ordinary entry: SUBMIT_RESULT 9.
    let lease_out = desk(&net, "lease.approved");
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", "leases", "laptop=600", "--approver", "alice"],
    );
    assert_eq!(c, 0, "{out}{err}");
    let lease_id = after(&format!("\n{out}"), "\nentry ").to_string();
    let lease_partial = desk(&net, "lease.partial");
    for (file, name, out_file) in [
        ("leases", "alice", &lease_partial),
        (lease_partial.as_str(), "bob", &lease_out),
    ] {
        let mut words = vec!["approve"];
        if file == "leases" {
            words.extend(["leases", "laptop=600"]);
        } else {
            words.push(file);
        }
        words.extend([
            "--approver",
            name,
            "--confirm",
            lease_id.as_str(),
            "--out",
            out_file.as_str(),
        ]);
        let (c, out, err) = approve_on(&net.admin, &soft, &words);
        assert_eq!(c, 0, "{name}: {out}{err}");
    }
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{lease_out}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "the signer's SUBMIT_RESULT 9 reaches the admin's machine",
        30,
        || net.admin.status().contains("SUBMIT_RESULT code 9"),
        || net.where_all(),
    );
    assert_eq!(net.admin.saved_epoch(), Some(0));
    // Bob is not offered a veto of his own key.
    let (c, out, err) = veto_on(&net.admin, &soft, &[&fb, "--approver", "bob"]);
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("never offered"), "{err}");
    assert!(out.is_empty(), "{out}");
    // Bob's veto of alice's key: shown, then signed, then published.
    let (c, out, err) = veto_on(&net.admin, &soft, &[&fa, "--approver", "bob"]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("approval key"), "{out}");
    assert!(out.contains(&format!("held re-root {held_id}")), "{out}");
    let digest = after(&out, "veto digest ").to_string();
    let veto_file = desk(&net, "alice.veto");
    let (c, out, err) = veto_on(
        &net.admin,
        &soft,
        &[
            &fa,
            "--approver",
            "bob",
            "--confirm",
            &digest,
            "--out",
            &veto_file,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "26", &format!("{veto_file}.publish")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "every machine dropped the held re-root",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.signer, &net.admin]
                .iter()
                .all(|m| held_lines(m).is_empty())
        },
        || net.where_all(),
    );
    // Offered again, from a file: refused, and held nowhere for five seconds.
    let again = desk(&net, "hold.again");
    let messages = k5control::file::export_entry(&P, &std::fs::read(&held_out).unwrap()).unwrap();
    std::fs::write(&again, k5control::file::write(&messages).unwrap()).unwrap();
    let (c, out, err) = net.hub_a.ctl(&["import", &again]);
    assert_eq!(c, 0, "{out}{err}");
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        for m in [&net.hub_a, &net.hub_b, &net.signer, &net.admin] {
            assert!(held_lines(m).is_empty(), "{} holds it again", m.name);
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // ---- A re-root that keeps both keys of the veto must list it.
    std::fs::write(net.desk.join("keep.plan"), "hold-one 172800\n").unwrap();
    let keep_file = desk(&net, "keep.unapproved");
    let (c, out, err) = net.admin.tool(&[
        "reroot",
        "build",
        &desk(&net, "keep.plan"),
        "--out",
        &keep_file,
        "--again",
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("CARRIES the veto of key"), "{out}");
    let built = SignedEntry::decode(&std::fs::read(&keep_file).unwrap()).unwrap();
    let Ok(Change::Reroot {
        lower,
        time,
        base_epoch,
        vetoes,
        state,
    }) = built.body.change(&P)
    else {
        panic!("a re-root")
    };
    assert_eq!(vetoes.len(), 1);
    let (t, bytes) = Change::Reroot {
        lower,
        time,
        base_epoch,
        vetoes: Vec::new(),
        state,
    }
    .encode();
    let mut bare = built.body.clone();
    bare.change_type = t;
    bare.change = bytes;
    let bare_file = desk(&net, "bare.unapproved");
    std::fs::write(&bare_file, bare.encode()).unwrap();
    let signed_before = soft.signed.get();
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", &bare_file, "--approver", "alice"],
    );
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("leaves out the veto"), "{err}");
    assert_eq!(soft.signed.get(), signed_before);
    // The signer refuses it too, approved by both keys (signed here, by hand).
    let digest = bare.approval_digest(&P);
    let sign = |seed: u8| {
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        let k = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        let s: p256::ecdsa::Signature = k.sign_prehash(&digest).unwrap();
        let mut b = [0u8; 64];
        b.copy_from_slice(&s.normalize_s().to_bytes());
        b
    };
    let mut approvals = vec![
        Approval::Keyed(alice, sign(0x51)),
        Approval::Keyed(bob, sign(0x52)),
    ];
    approvals.sort_by_key(|a| match a {
        Approval::Keyed(r, _) => *r,
        Approval::Indexed(..) => [0xff; 34],
    });
    let bare_signed = SignedEntry {
        body: bare,
        approvals,
        device_sig: None,
        cosign: None,
    };
    let bare_submit = desk(&net, "bare.submit");
    std::fs::write(
        &bare_submit,
        k5control::frames::Frame::Submit(bare_signed.encode())
            .encode()
            .1,
    )
    .unwrap();
    let (c, out, err) = net.admin.ctl(&["publish", "23", &bare_submit]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "the signer's SUBMIT_RESULT 3 reaches the admin's machine",
        30,
        || net.admin.status().contains("SUBMIT_RESULT code 3"),
        || net.where_all(),
    );

    // ---- Carol's key replaces bob's, with time set.
    let time = 10_000u64;
    std::fs::write(
        net.desk.join("replace.plan"),
        format!(
            "# carol's Mac replaces bob's\napprover add carol.record {fc_net}\napprover drop \
             {fb}\ntime {time}\n"
        ),
    )
    .unwrap();
    let replace_file = desk(&net, "replace.unapproved");
    let (c, out, err) = net.admin.tool(&[
        "reroot",
        "build",
        &desk(&net, "replace.plan"),
        "--out",
        &replace_file,
        "--again",
    ]);
    assert_eq!(c, 0, "{out}{err}");
    for want in [
        format!("ADDS approval key (P-256) {fc_net}"),
        format!("DROPS approval key (P-256) {fb}"),
        "approval keys: 2 before, 2 after".to_string(),
        format!("SETS TIME to {time}"),
        "ENDS the veto of key".to_string(),
    ] {
        assert!(out.contains(&want), "{want}:\n{out}");
    }
    let id = after(&out, "RE-ROOT entry ").to_string();
    // Carol's key is one it adds: refused before anything is shown.
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", &replace_file, "--approver", "carol"],
    );
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("one this re-root ADDS"), "{err}");
    assert!(out.is_empty(), "shown: {out}");
    let partial = desk(&net, "replace.partial");
    let approved = desk(&net, "replace.approved");
    for (file, name, out_file, want) in [
        (
            &replace_file,
            "alice",
            &partial,
            "the first of TWO approvals",
        ),
        (&partial, "bob", &approved, "TWO APPROVALS"),
    ] {
        // Alice approved the held re-root on this head: `--again`, as it was vetoed.
        let (c, out, err) = approve_on(
            &net.admin,
            &soft,
            &[
                "approve",
                file,
                "--approver",
                name,
                "--confirm",
                &id,
                "--out",
                out_file,
                "--again",
            ],
        );
        assert_eq!(c, 0, "{name}: {out}{err}");
        assert!(out.contains(want), "{name}: {out}");
    }
    let e = SignedEntry::decode(&std::fs::read(&approved).unwrap()).unwrap();
    let keys: Vec<[u8; 34]> = e
        .approvals
        .iter()
        .map(|a| match a {
            Approval::Keyed(r, _) => *r,
            Approval::Indexed(..) => panic!("keyed"),
        })
        .collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(keys, sorted, "in ascending order of key record");
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{approved}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    let id_bytes: [u8; 32] = hex::decode(&id).unwrap();
    until(
        "every machine applied the re-root at once",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.signer, &net.admin]
                .iter()
                .all(|m| roster_of(m).log().last_reroot() == id_bytes)
        },
        || net.where_all(),
    );
    for m in [&net.hub_a, &net.hub_b, &net.signer, &net.admin] {
        let r = roster_of(m);
        let st = r.log().state();
        assert!(
            st.admin.contains(&carol) && !st.admin.contains(&bob),
            "{}",
            m.name
        );
        assert!(r.vetoes_in_force().is_empty(), "{}: the veto ended", m.name);
        assert_eq!(st.members.len(), 2, "{}: the members carried over", m.name);
        assert_eq!(st.hubs.len(), 2, "{}: the hubs carried over", m.name);
    }
    // Time: the signer's own, and the heartbeat it signs at once (issued time + 1). A
    // machine given that heartbeat before the re-root itself keeps it and judges it again
    // once the re-root is applied (control draft 121, §6.2 step 3), so the gap is the
    // time the two take to arrive (§6.5): the 30 seconds of the other waits.
    until(
        "the signer took the re-root's time and every machine its heartbeat",
        30,
        || {
            number_after(&net.signer.status(), "signer time ").is_some_and(|t| t >= time)
                && [&net.hub_a, &net.hub_b, &net.admin]
                    .iter()
                    .all(|m| number_after(&m.status(), "top Some(").is_some_and(|t| t > time))
        },
        || net.where_all(),
    );

    // ---- Carol's key approves an ordinary entry; bob's is refused.
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", "leases", "laptop=700", "--approver", "bob"],
    );
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("not in this network's admin list"), "{err}");
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", "leases", "laptop=700", "--approver", "carol"],
    );
    assert_eq!(c, 0, "{out}{err}");
    let entry = after(&format!("\n{out}"), "\nentry ").to_string();
    let p1 = desk(&net, "after.partial");
    let a1 = desk(&net, "after.approved");
    for (words, name) in [
        (
            vec![
                "approve",
                "leases",
                "laptop=700",
                "--approver",
                "carol",
                "--confirm",
                entry.as_str(),
                "--out",
                p1.as_str(),
            ],
            "carol",
        ),
        (
            vec![
                "approve",
                p1.as_str(),
                "--approver",
                "alice",
                "--confirm",
                entry.as_str(),
                "--out",
                a1.as_str(),
            ],
            "alice",
        ),
    ] {
        let (c, out, err) = approve_on(&net.admin, &soft, &words);
        assert_eq!(c, 0, "{name}: {out}{err}");
    }
    let (c, out, err) = net.admin.ctl(&["publish", "23", &format!("{a1}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "every machine accepted carol's and alice's lease change",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.signer, &net.admin]
                .iter()
                .all(|m| roster_of(m).log().state().leases[3] == 700)
        },
        || net.where_all(),
    );
    net.end();
}

/// With no daemon running (the tools read the saved roster): in a network of three
/// approvers whose base allows no held form (`hold-one 0`), one approval alone is refused
/// before anything is shown or signed; and no approver is offered a veto of its own key.
#[test]
fn one_approval_alone_is_refused_where_the_base_allows_no_held_form() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (net, mut soft) = machines_with_approvers();
    soft.keys.push(("carol", 0x53));
    let carol = soft_record(0x53);
    std::fs::write(
        net.desk.join("carol.record"),
        approver::record_text("carol", &carol, approver::ACCESS_TOUCH_ID_OR_PASSWORD),
    )
    .unwrap();
    let text = std::fs::read_to_string(net.desk.join("approvers.conf")).unwrap();
    let three = text.replace("hold-one 86400\n", "hold-one 0\n")
        + &format!("approver carol.record {}\n", tools::key_fp(&P, &carol));
    assert!(three.contains("hold-one 0\n"), "{three}");
    std::fs::write(net.desk.join("three.conf"), three).unwrap();
    let unapproved = desk(&net, "three.entry0.unapproved");
    let (c, out, err) = net.admin.tool(&[
        "network",
        "create",
        &desk(&net, "three.conf"),
        "--out",
        &unapproved,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    let network: [u8; 32] = hex::decode(after(&out, "network lab: id ")).unwrap();
    let id = hex::encode(&network);
    let (p1, p2, approved) = (
        desk(&net, "three.p1"),
        desk(&net, "three.p2"),
        desk(&net, "three.approved"),
    );
    for (file, name, out_file) in [
        (&unapproved, "alice", &p1),
        (&p1, "bob", &p2),
        (&p2, "carol", &approved),
    ] {
        let (c, out, err) = approve_on(
            &net.admin,
            &soft,
            &[
                "approve",
                file,
                "--approver",
                name,
                "--confirm",
                &id,
                "--out",
                out_file,
            ],
        );
        assert_eq!(c, 0, "{name}: {out}{err}");
    }
    for m in net.all() {
        m.write_config(&network);
    }
    let entry0 = desk(&net, "three.entry0");
    let (c, out, err) = net
        .signer
        .tool(&["network", "cosign", &approved, "--out", &entry0]);
    assert_eq!(c, 0, "{out}{err}");
    let (c, out, err) = net.admin.tool(&["network", "start", &entry0]);
    assert_eq!(c, 0, "{out}{err}");

    std::fs::write(net.desk.join("r.plan"), "routine-need 1\n").unwrap();
    let file = desk(&net, "r.unapproved");
    let (c, out, err) = net.admin.tool(&[
        "reroot",
        "build",
        &desk(&net, "r.plan"),
        "--no-hubs",
        "--out",
        &file,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("hubs: NOT ASKED (--no-hubs)"), "{out}");
    let signed = soft.signed.get();
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", &file, "--approver", "alice", "--held"],
    );
    assert_eq!(c, 1, "{out}{err}");
    assert!(
        err.contains("allows no re-root approved by one approver alone"),
        "{err}"
    );
    assert!(out.is_empty(), "shown: {out}");
    assert_eq!(soft.signed.get(), signed, "signed");
    // Two approvals are the form here: alice's is the first of two.
    let (c, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", &file, "--approver", "alice"],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("the first of TWO approvals"), "{out}");
    // No approver is offered a veto of its own key; another's is shown.
    for (name, seed) in [("alice", 0x51), ("bob", 0x52), ("carol", 0x53)] {
        let own = tools::key_fp(&P, &soft_record(seed));
        let (c, out, err) = veto_on(&net.admin, &soft, &[&own, "--approver", name]);
        assert_eq!(c, 1, "{name}: {out}{err}");
        assert!(err.contains("never offered"), "{name}: {err}");
        assert!(out.is_empty(), "{name}: {out}");
    }
    let (c, out, err) = veto_on(
        &net.admin,
        &soft,
        &[&tools::key_fp(&P, &carol), "--approver", "alice"],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains("VETO on network") && out.contains("nothing was signed"),
        "{out}"
    );
    assert_eq!(soft.signed.get(), signed, "signed");
    net.end();
}

// ---------------------------------------------------------------------------------------
// Re-root part 2: the switch to the standby key, its move to the new signer host, and
// the retiring re-root that follows (control §5.3, §5.4).

/// The laptop's standby, for a test on Linux (no Secure Enclave): the seed of the network's
/// standby key file, opened with no one asked. The program opens it in the Enclave
/// behind Touch ID (`tools::standby::open_seed`).
struct SoftStandby {
    key_file: PathBuf,
    asked: std::cell::RefCell<Vec<String>>,
}

impl tools::handover::SeedOpener for SoftStandby {
    fn open(
        &self,
        _dir: &Path,
        reason: &str,
    ) -> Result<
        (
            k5p_crypto::Zeroizing<[u8; 32]>,
            k5control::state::HybridPublic,
        ),
        tools::Fail,
    > {
        self.asked.borrow_mut().push(reason.to_string());
        let b = std::fs::read(&self.key_file).unwrap();
        let mut seed = k5p_crypto::Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&b[1..33]);
        let public = HybridSecret::from_seed(&P, &seed).unwrap().public().clone();
        Ok((seed, public))
    }
}

/// The switch to the standby key, through real daemons (control §5.3; re-root part 2):
/// - the new signer host is a member (a server); the switch makes it a member with the
///   role signer (control §5.5's spare); it makes a transport key, signed by its device
///   key;
/// - the plan's `signer switch` line, two approvals, and the laptop's `cosign-standby`:
///   the standby co-signs (one opening of its seed, its record written before) and seals
///   the seed to the transport key; a transport key signed by another key is refused
///   before anything is opened;
/// - published, every machine applies the switch at once and the old signer stops
///   signing; the host takes the seed, checked against the re-root's active key, and
///   writes a receipt; started as the signer, its heartbeat is accepted everywhere;
/// - the laptop destroys its sealed copy only on that receipt;
/// - then the retiring re-root: a brand-new key made on the host (`key --signer --next`),
///   the plan's `signer new` line, two approvals in the "two tokens" form with its
///   sentence, co-signed by the brand-new key, held by every machine for 86,400 seconds.
#[test]
fn the_standby_switch_moves_the_key_and_a_brand_new_key_retires_it() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    switched_and_retiring_held().net.end();
}

/// Where [`switched_and_retiring_held`] leaves the network: the moved key active on the
/// host (the joiner), and the retiring re-root held everywhere.
#[cfg_attr(not(feature = "dev-shared-clock"), allow(dead_code))]
struct RetiringHeld {
    net: Net,
    /// The retiring re-root's entry id, in hex.
    id: String,
    /// Its `time`.
    time: u64,
}

/// The switch and the retiring re-root of [`the_standby_switch_moves_the_key_and_a_brand_new_key_retires_it`],
/// up to the retiring re-root held by every machine.
fn switched_and_retiring_held() -> RetiringHeld {
    let (mut net, soft) = machines_with_approvers();
    // The spare: the joiner's machine, listed as a member; the switch gives it the role
    // signer.
    let rec = desk(&net, "spare.record");
    let (c, out, err) = net.joiner.tool(&["network", "record", &rec]);
    assert_eq!(c, 0, "{out}{err}");
    let conf = std::fs::read_to_string(net.desk.join("approvers.conf")).unwrap()
        + "member spare.record spare server 198.18.0.177 2001:2:0:177::1\n";
    std::fs::write(net.desk.join("approvers.conf"), conf).unwrap();
    let network = founded_by_approvers(&net, &soft);
    let entry0 = desk(&net, "lab.entry0");
    let (c, out, err) = net.joiner.tool(&["network", "start", &entry0]);
    assert_eq!(c, 0, "{out}{err}");
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
        &mut net.joiner,
    ] {
        m.start();
    }
    let (hub_a, hub_b) = (hex::encode(&net.hub_a.id), hex::encode(&net.hub_b.id));
    until(
        "the signer caught up and the admin's daemon has both hubs' HEADs",
        90,
        || {
            let s = net.admin.status();
            net.signer.status().contains("caught up: true")
                && s.contains(&format!("hub head {hub_a}"))
                && s.contains(&format!("hub head {hub_b}"))
        },
        || net.where_all(),
    );

    // ---- The host's transport key.
    let (c, out, err) = net.joiner.tool(&["standby", "receive", "--prepare"]);
    assert_eq!(c, 0, "{out}{err}");
    let transport = net.joiner.dir.join("standby-transport.public");
    assert!(transport.exists(), "{out}");
    assert!(net.joiner.dir.join("keys/standby-transport").exists());

    // ---- The switch: built, approved by both.
    let (c, out, err) = net.admin.tool(&[
        "network",
        "standby",
        &desk(&net, "next.key"),
        &desk(&net, "next.public"),
    ]);
    assert_eq!(c, 0, "{out}{err}");
    std::fs::write(
        net.desk.join("switch.plan"),
        "signer switch next.public sig\nrole spare signer\ntime 100000\n",
    )
    .unwrap();
    let unapproved = desk(&net, "switch.unapproved");
    let (c, out, err) = net.admin.tool(&[
        "reroot",
        "build",
        &desk(&net, "switch.plan"),
        "--out",
        &unapproved,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("CHANGES THE ACTIVE SIGNER KEY"), "{out}");
    assert!(out.contains("CHANGES THE STANDBY SIGNER KEY"), "{out}");
    let id = after(&out, "RE-ROOT entry ").to_string();
    let switch_time: u64 = after(&out, "\ntime: ").parse().unwrap();
    let (partial, approved) = (desk(&net, "switch.partial"), desk(&net, "switch.approved"));
    for (file, name, out_file) in [
        (&unapproved, "alice", &partial),
        (&partial, "bob", &approved),
    ] {
        let (c, out, err) = approve_on(
            &net.admin,
            &soft,
            &[
                "approve",
                file,
                "--approver",
                name,
                "--confirm",
                &id,
                "--out",
                out_file,
            ],
        );
        assert_eq!(c, 0, "{name}: {out}{err}");
    }

    // ---- The laptop: a transport key signed by another key is refused before any
    // opening; the real one is co-signed and sealed to.
    let apdir = net.desk.join("laptop");
    std::fs::create_dir_all(&apdir).unwrap();
    let laptop = SoftStandby {
        key_file: net.desk.join("standby.key"),
        asked: std::cell::RefCell::new(Vec::new()),
    };
    let cosign = |words: &[&str]| {
        let mut args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
        args.extend([
            "--config".to_string(),
            net.admin.conf_str(),
            "--approver-dir".to_string(),
            apdir.display().to_string(),
        ]);
        let mut out = Vec::new();
        let r = tools::handover::cosign_standby(&P, &args, &mut out, &laptop);
        (r.map_err(|f| f.msg), String::from_utf8(out).unwrap())
    };
    // The receiving member, named by its device key (as its `--prepare` screen shows it).
    let spare_fp = {
        let r = roster_of(&net.joiner);
        let spare = r
            .log()
            .state()
            .members
            .iter()
            .find(|m| m.peer_id == net.joiner.id)
            .unwrap()
            .device
            .clone();
        tools::hybrid_fp(&P, &spare)
    };
    // Transport keys signed by other members: the admin's own machine, and the old
    // signer's (a member with the role signer until this switch removes it). Each refused
    // before the seed is opened (control §5.3).
    for (m, name) in [(&net.admin, "alpha"), (&net.signer, "sig")] {
        let other = desk(&net, &format!("{name}.transport"));
        let (c, out, err) = m.tool(&["standby", "receive", "--prepare", "--out", &other]);
        assert_eq!(c, 0, "{name}: {out}{err}");
        let (r, out) = cosign(&[
            &approved,
            "--to",
            &spare_fp,
            "--transport",
            &other,
            "--confirm",
            &id,
        ]);
        let why = r.expect_err("another member's transport key");
        // Refused at step 2: as no member with the role signer in the state the switch
        // makes, or as not the member named with --to.
        assert!(
            why.contains("the member named with --to")
                || why.contains("no member with the role signer"),
            "{name}: {why}"
        );
        assert!(out.is_empty(), "{name}: {out}");
        assert!(
            laptop.asked.borrow().is_empty(),
            "{name}: the seed was opened"
        );
    }
    let mut forged =
        tools::handover::Transport::decode(&std::fs::read(&transport).unwrap()).unwrap();
    forged.sig[7] ^= 1;
    let forged_file = desk(&net, "forged.transport");
    std::fs::write(&forged_file, forged.encode()).unwrap();
    let (r, out) = cosign(&[
        &approved,
        "--to",
        &spare_fp,
        "--transport",
        &forged_file,
        "--confirm",
        &id,
    ]);
    let why = r.expect_err("a forged transport key");
    assert!(why.contains("not signed by spare's device key"), "{why}");
    assert!(out.is_empty(), "{out}");
    assert!(laptop.asked.borrow().is_empty(), "the seed was opened");
    let cosigned = desk(&net, "switch.cosigned");
    let transport_s = transport.display().to_string();
    let (r, out) = cosign(&[
        &approved,
        "--to",
        &spare_fp,
        "--transport",
        &transport_s,
        "--confirm",
        &id,
        "--out",
        &cosigned,
    ]);
    r.unwrap_or_else(|why| panic!("{why}\n{out}"));
    assert!(out.contains("move the key to spare"), "{out}");
    assert_eq!(laptop.asked.borrow().len(), 1, "one opening of the seed");
    assert!(
        laptop.asked.borrow()[0].contains(&id),
        "{:?}",
        laptop.asked.borrow()
    );
    let record = std::fs::read_to_string(apdir.join("standby.record")).unwrap();
    assert!(
        record.contains(&id),
        "the record names the switch: {record}"
    );
    // A second body on the same head: refused by the record.
    let (r, _) = cosign(&[
        &unapproved,
        "--to",
        &spare_fp,
        "--transport",
        &transport_s,
        "--confirm",
        &id,
    ]);
    assert!(r.is_err());

    // ---- Published: every machine applies it, the old signer stops.
    let file = format!("{cosigned}.file");
    let (c, out, err) = net.hub_a.ctl(&["import", &file]);
    assert_eq!(c, 0, "{out}{err}");
    let id_bytes: [u8; 32] = hex::decode(&id).unwrap();
    until(
        "every machine but the old signer's applied the switch",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.admin, &net.joiner]
                .iter()
                .all(|m| roster_of(m).log().last_reroot() == id_bytes)
        },
        || net.where_all(),
    );
    // The switch removed the old signer's machine (control §5.3): the hubs end their
    // sessions with it, and it hears of the switch from no one; its roster is the one
    // before it.
    assert_ne!(roster_of(&net.signer).log().last_reroot(), id_bytes);

    // ---- The host takes the seed, and signs.
    net.joiner.stop();
    let move_file = format!("{cosigned}.move");
    let receipt = net.joiner.dir.join("standby-receipt");
    let (c, out, err) = net.joiner.tool(&[
        "standby", "receive", "--take", &move_file, "--reroot", &cosigned,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(receipt.exists() && net.joiner.dir.join("keys/signer-key").exists());
    assert!(
        !net.joiner.dir.join("keys/standby-transport").exists(),
        "the transport key stays"
    );
    net.joiner.role = Role::Signer;
    net.joiner.write_config(&network);
    // CN186 (control draft 128, §5.2): the switch set a large time (the plan's 100,000),
    // and the host starts as the signer some time after it applied the switch, with no
    // saved signer time. Its time at the start is the highest of the saved one (none),
    // its machine's est (which has counted on from the re-root's time) and the re-root's
    // time: so its first heartbeat is above the re-root's time, close to the members'
    // est, accepted at once, and every lease holds. (Before draft 128 it started at 0,
    // and no heartbeat of its was accepted while the network's time was above it.)
    until(
        "the network's time is 10 seconds past the switch's",
        30,
        || number_after(&net.admin.status(), "est Some(").is_some_and(|e| e >= switch_time + 10),
        || net.where_all(),
    );
    net.joiner.start();
    // The new key's first heartbeat can reach a machine before the switch's re-root has:
    // §6.2's second slot (control draft 126, row CN185) keeps it there and accepts it when
    // the re-root lands.
    until(
        "the new signer's heartbeat is accepted by the hubs and the admin's machine, above \
         the switch's time, close to their est, and every lease holds",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.admin].iter().all(|m| {
                let s = m.status();
                let (top, est) = (number_after(&s, "top Some("), number_after(&s, "est Some("));
                s.contains("Fresh by a heartbeat")
                    && top.is_some_and(|t| t > switch_time)
                    // The shortest lease of the fleet's (the laptops', 900 s) holds.
                    && top.zip(est).is_some_and(|(t, e)| e.saturating_sub(t) <= 900)
            })
        },
        || net.where_all(),
    );

    // `k5net key --signer --check`: the host's key is the active one; the old signer's is
    // not (each prints a fingerprint, never the key).
    let check = |m: &Machine| {
        run::main(&[
            "key".to_string(),
            "--signer".into(),
            "--check".into(),
            "--config".into(),
            m.conf_str(),
        ])
    };
    assert_eq!(check(&net.joiner), 0, "the moved key is the active one");
    // The old signer's machine, given the roster after the switch (its state file from
    // a machine that applied it): its key opens and is not the active one.
    net.signer.stop();
    std::fs::copy(net.joiner.dir.join("state"), net.signer.dir.join("state")).unwrap();
    assert_eq!(
        check(&net.signer),
        1,
        "the old signer's key is no longer active"
    );

    // ---- The laptop: the receipt checked, then its copy destroyed.
    for f in ["standby.key", "standby.public"] {
        std::fs::write(apdir.join(f), b"stand-in").unwrap();
    }
    let public: [u8; 1984] = tools::standby::public_bytes(
        HybridSecret::from_seed(
            &P,
            &std::fs::read(net.desk.join("standby.key")).unwrap()[1..33]
                .try_into()
                .unwrap(),
        )
        .unwrap()
        .public(),
    )
    .try_into()
    .unwrap();
    let mut out = Vec::new();
    tools::handover::moved_in(
        &P,
        &apdir,
        &std::fs::read(&receipt).unwrap(),
        &public,
        &mut out,
    )
    .unwrap();
    assert!(!apdir.join("standby.key").exists());
    assert!(
        std::fs::read_to_string(apdir.join("standby.log"))
            .unwrap()
            .contains("moved: receipt")
    );

    // ---- The retiring re-root: a brand-new key made on the host.
    let (code, _) = (
        run::main(&[
            "key".to_string(),
            "--signer".into(),
            "--next".into(),
            "--config".into(),
            net.joiner.conf_str(),
        ]),
        (),
    );
    assert_eq!(code, 0);
    let next_public = net.joiner.dir.join("signer-next.public");
    // The build asks each hub's last HEAD, which names the switch within a minute.
    let switch_id = hex::encode(&id_bytes);
    until(
        "both hubs' HEADs at the admin's machine name the switch as their last re-root",
        90,
        || {
            let s = net.admin.status();
            s.lines()
                .filter(|l| {
                    l.starts_with("hub head ") && l.contains(&format!("reroot {switch_id}"))
                })
                .count()
                == 2
        },
        || net.where_all(),
    );
    std::fs::write(
        net.desk.join("retire.plan"),
        format!("signer new {}\n", next_public.display()),
    )
    .unwrap();
    let unapproved = desk(&net, "retire.unapproved");
    let (c, out, err) = net.admin.tool(&[
        "reroot",
        "build",
        &desk(&net, "retire.plan"),
        "--out",
        &unapproved,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains("A BRAND-NEW SIGNER KEY: TWO APPROVALS, HELD ONE DAY"),
        "{out}"
    );
    let id = after(&out, "RE-ROOT entry ").to_string();
    let retire_time: u64 = after(&out, "\ntime: ").parse().unwrap();
    let (c, _, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", &unapproved, "--approver", "alice", "--held"],
    );
    assert_eq!(c, 1, "one approval alone for a brand-new key: {err}");
    let (partial, approved) = (desk(&net, "retire.partial"), desk(&net, "retire.approved"));
    for (file, name, out_file) in [
        (&unapproved, "alice", &partial),
        (&partial, "bob", &approved),
    ] {
        let (c, out, err) = approve_on(
            &net.admin,
            &soft,
            &[
                "approve",
                file,
                "--approver",
                name,
                "--confirm",
                &id,
                "--out",
                out_file,
            ],
        );
        assert_eq!(c, 0, "{name}: {out}{err}");
        assert!(out.contains("A BRAND-NEW SIGNER KEY"), "{name}: {out}");
    }
    let cosigned = desk(&net, "retire.cosigned");
    let (c, out, err) = net.joiner.tool(&[
        "reroot",
        "cosign-new",
        &approved,
        "--confirm",
        &id,
        "--out",
        &cosigned,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    let file = format!("{cosigned}.file");
    let (c, out, err) = net.hub_a.ctl(&["import", &file]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "every machine holds the retiring re-root for a day",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.admin, &net.joiner]
                .iter()
                .all(|m| {
                    held_lines(m).iter().any(|l| {
                        l.starts_with(&format!("held re-root {id} left "))
                            && number_after(l, " left ").is_some_and(|s| s > 86_000 && s <= 86_400)
                    })
                })
        },
        || net.where_all(),
    );
    RetiringHeld {
        net,
        id,
        time: retire_time,
    }
}

/// Past the retiring re-root's hold (control §5.2 L377, §5.4; CN184), on the shared clock
/// (feature `dev-shared-clock`): a day on, every machine applies it; the host, which
/// holds the brand-new key beside the moved one in files, asks for its key once and is
/// lent the brand-new one, which takes the moved key's name (the moved key overwritten,
/// the next file gone) with no restart; it catches up (`GET_HELD` to every hub, and
/// `HEAD`) and signs, and the new generation's heartbeat is accepted by the hubs and the
/// admin's machine; the host raises no "no longer the signer" alarm.
#[cfg(feature = "dev-shared-clock")]
#[test]
fn past_the_retiring_hold_the_host_signs_with_the_brand_new_key_with_no_restart() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let RetiringHeld { net, id, time } = switched_and_retiring_held();
    let keys = net.joiner.dir.join("keys");
    let next = std::fs::read(keys.join("signer-key-next")).unwrap();
    let moved = std::fs::read(keys.join("signer-key")).unwrap();
    assert_ne!(next, moved);
    let count = |m: &Machine, what: &str| {
        number_after(&m.status(), &format!("{what}: "))
            .unwrap_or_else(|| panic!("no {what} in the status"))
    };
    let (took, held_asks) = (
        count(&net.joiner, "signer_took_key"),
        count(&net.joiner, "held_asks"),
    );
    let id_bytes: [u8; 32] = hex::decode(&id).unwrap();

    // ---- A day on, for every daemon at once.
    k5net_daemon::clock::advance_shared(Duration::from_secs(86_400 + 5));
    until(
        "every machine applied the retiring re-root",
        60,
        || {
            [&net.hub_a, &net.hub_b, &net.admin, &net.joiner]
                .iter()
                .all(|m| roster_of(m).log().last_reroot() == id_bytes)
        },
        || net.where_all(),
    );
    // The new generation's heartbeat: accepted after the re-root, which set `top` to its
    // own time.
    until(
        "the new generation's heartbeat is accepted by the hubs and the admin's machine",
        90,
        || {
            [&net.hub_a, &net.hub_b, &net.admin].iter().all(|m| {
                let s = m.status();
                s.contains("Fresh by a heartbeat")
                    && number_after(&s, "top Some(").is_some_and(|t| t > time)
            })
        },
        || net.where_all(),
    );
    // One key request, answered with the brand-new key, which took the moved key's name.
    assert_eq!(
        count(&net.joiner, "signer_took_key"),
        took + 1,
        "one take-up"
    );
    assert_eq!(
        std::fs::read(keys.join("signer-key")).unwrap(),
        next,
        "the brand-new key under the signer key's name"
    );
    assert!(
        !keys.join("signer-key-next").exists(),
        "the next file renamed into place"
    );
    // The catch-up: GET_HELD to every hub (two), and the hubs had its HEAD.
    assert!(
        count(&net.joiner, "held_asks") >= held_asks + 2,
        "GET_HELD to every hub: {}",
        net.joiner.status()
    );
    eprintln!("PAST THE HOLD, the host:\n{}", net.joiner.status());
    let alarms = net.joiner.alarms();
    assert!(
        !alarms.iter().any(|a| a.contains("no longer the signer")),
        "the host said it is no longer the signer: {alarms:?}"
    );
    net.end();
}

// ---------------------------------------------------------------------------------------
// Hub to hub (control draft 129 §8 L560, row CN187): every hub holds a session with every
// other hub in the list, each starting the handshake when it has none.

/// What `m`'s data loop holds of `peer`: whether a session is up, and whether it holds
/// a standing want for it (K5P §9.1).
fn session_and_want(m: &Machine, peer: &[u8; 16]) -> (bool, bool) {
    let live = m.daemon().live().expect("running");
    live.observer
        .peers()
        .into_iter()
        .find(|v| &v.id == peer)
        .map_or((false, false), |v| (v.session.is_some(), v.wants))
}

/// The network of the approvers' tests, hubs first, then the signer and the admin's
/// machine, running and caught up.
fn approvers_running() -> (Net, Soft) {
    let (mut net, soft) = machines_with_approvers();
    founded_by_approvers(&net, &soft);
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
    ] {
        m.start();
    }
    let (hub_a, hub_b) = (hex::encode(&net.hub_a.id), hex::encode(&net.hub_b.id));
    until(
        "the signer caught up and the admin's daemon has both hubs' HEADs",
        90,
        || {
            let s = net.admin.status();
            net.signer.status().contains("caught up: true")
                && s.contains(&format!("hub head {hub_a}"))
                && s.contains(&format!("hub head {hub_b}"))
        },
        || net.where_all(),
    );
    (net, soft)
}

/// Each hub holds a session with the other: both ends up, from the other's roster
/// address.
fn hubs_hold_each_other(net: &Net, what: &str) {
    until(
        what,
        30,
        || {
            session_and_want(&net.hub_a, &net.hub_b.id).0
                && session_and_want(&net.hub_b, &net.hub_a.id).0
        },
        || net.where_all(),
    );
}

/// CN187 (a): both hubs connect to each other (the one that came up first holds its
/// standing want until the other is there), and no hub wants a member: the members'
/// sessions are the members' to start.
#[test]
fn every_hub_holds_a_session_with_every_other_hub_and_none_with_a_member_of_its_own() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (net, _soft) = approvers_running();
    hubs_hold_each_other(&net, "each hub holds a session with the other");
    for hub in [&net.hub_a, &net.hub_b] {
        for member in [&net.signer, &net.admin] {
            assert!(
                !session_and_want(hub, &member.id).1,
                "{} holds a standing want for the member {}",
                hub.name,
                member.name
            );
        }
    }
    net.end();
}

/// A one-approval re-root (`hold-one <hold_one>`), approved by `who` alone and published
/// from the admin's machine, held by every running machine: its entry id.
#[cfg(feature = "dev-shared-clock")]
fn held_everywhere(net: &Net, soft: &Soft, who: &str, plan: &str, hold_one: u32) -> String {
    std::fs::write(
        net.desk.join(format!("{plan}.plan")),
        format!("hold-one {hold_one}\n"),
    )
    .unwrap();
    let unapproved = desk(net, &format!("{plan}.unapproved"));
    let (c, out, err) = net.admin.tool(&[
        "reroot",
        "build",
        &desk(net, &format!("{plan}.plan")),
        "--out",
        &unapproved,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    let id = after(&out, "RE-ROOT entry ").to_string();
    let approved = desk(net, &format!("{plan}.approved"));
    let (c, out, err) = approve_on(
        &net.admin,
        soft,
        &[
            "approve",
            &unapproved,
            "--approver",
            who,
            "--held",
            "--confirm",
            &id,
            "--out",
            &approved,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    // Published; the signer answers `SUBMIT_RESULT` 8 while it is not caught up (as
    // after a re-root's hold ends there, control §5.1), and then it is published again,
    // as an operator would.
    let held = || {
        [&net.hub_a, &net.hub_b, &net.admin].iter().all(|m| {
            held_lines(m)
                .iter()
                .any(|l| l.starts_with(&format!("held re-root {id} left ")))
        })
    };
    let first = Instant::now();
    for n in 1..=3 {
        let (c, out, err) = net
            .admin
            .ctl(&["publish", "23", &format!("{approved}.submit")]);
        assert_eq!(c, 0, "{out}{err}");
        let t0 = Instant::now();
        while !held() && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(100));
        }
        if held() {
            eprintln!(
                "{plan}: held after {n} publish(es), {} ms after the first",
                first.elapsed().as_millis()
            );
            return id;
        }
    }
    until(
        "the hubs and the admin's machine hold the re-root",
        30,
        held,
        || net.where_all(),
    );
    id
}

/// CN187 (b) and (c), on the shared clock (feature `dev-shared-clock`):
/// - a held re-root, held at both hubs and the admin's machine; the hub-to-hub session
///   cut during the hold (hub B restarted) comes back, each hub holding the other; a day
///   on, it is applied at the hold's end by both hubs and by the admin's machine (draft
///   61: a hub whose hold ends needs the other hub's whole answer);
/// - another held re-root on it, vetoed at one hub: the veto is published at hub A alone,
///   and hub B and the admin's machine drop the re-root within seconds, as hub A does.
#[cfg(feature = "dev-shared-clock")]
#[test]
fn a_held_reroot_applies_on_both_hubs_and_a_veto_at_one_reaches_the_other() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut net, soft) = approvers_running();
    hubs_hold_each_other(&net, "each hub holds a session with the other");
    // ---- Held; the hub-to-hub session cut during the hold, and back.
    let id = held_everywhere(&net, &soft, "bob", "first", 172_800);
    net.hub_b.stop();
    net.hub_b.start();
    hubs_hold_each_other(&net, "the hub-to-hub session is back after the cut");
    // ---- A day on: applied at the hold's end by both hubs and the admin's machine.
    let id_bytes: [u8; 32] = hex::decode(&id).unwrap();
    k5net_daemon::clock::advance_shared(Duration::from_secs(86_400 + 5));
    until(
        "both hubs and the admin's machine applied the held re-root at its hold's end",
        60,
        || {
            [&net.hub_a, &net.hub_b, &net.admin]
                .iter()
                .all(|m| roster_of(m).log().last_reroot() == id_bytes)
        },
        || net.where_all(),
    );
    // ---- Another, held on the re-root just applied (the signer co-signs one re-root
    // for one head), vetoed at hub A alone: hub B and the admin's machine drop it within
    // seconds, as hub A does.
    let admin_heads = |net: &Net| {
        let s = net.admin.status();
        [&net.hub_a, &net.hub_b].iter().all(|h| {
            s.lines().any(|l| {
                l.starts_with(&format!("hub head {}", hex::encode(&h.id)))
                    && l.contains(&format!("reroot {id}"))
            })
        })
    };
    until(
        "both hubs' HEADs at the admin's machine name the applied re-root",
        90,
        || admin_heads(&net),
        || net.where_all(),
    );
    let vetoed = held_everywhere(&net, &soft, "alice", "second", 259_200);
    let fa = tools::key_fp(&P, &soft_record(0x51));
    let (c, out, err) = veto_on(&net.admin, &soft, &[&fa, "--approver", "bob"]);
    assert_eq!(c, 0, "{out}{err}");
    let digest = after(&out, "veto digest ").to_string();
    let veto_file = desk(&net, "alice.veto");
    let (c, out, err) = veto_on(
        &net.admin,
        &soft,
        &[
            &fa,
            "--approver",
            "bob",
            "--confirm",
            &digest,
            "--out",
            &veto_file,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    let (c, out, err) = net
        .hub_a
        .ctl(&["publish", "26", &format!("{veto_file}.publish")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "hub B and the admin's machine dropped the vetoed re-root, as hub A did",
        10,
        || {
            [&net.hub_a, &net.hub_b, &net.admin].iter().all(|m| {
                !held_lines(m)
                    .iter()
                    .any(|l| l.starts_with(&format!("held re-root {vetoed} ")))
            })
        },
        || net.where_all(),
    );
    net.end();
}

// ---------------------------------------------------------------------------------------
// A fork (control §4.2): a member frozen by a FORK_PROOF, through restarts, and the
// re-root that ends it.

/// A body of the admin's head, approved by alice and then bob (the two approvers),
/// written to the desk as `<name>.approved`, then co-signed here by the signer's key, as
/// the signer would have co-signed it: the co-signed entry's bytes. `again`: a body at a
/// position approved here already (the note, control §5.1).
fn cosigned_leases(
    net: &Net,
    soft: &Soft,
    signer: &HybridSecret,
    laptop: u32,
    again: bool,
) -> Vec<u8> {
    let lease = format!("laptop={laptop}");
    let mut base = vec!["approve", "leases", lease.as_str(), "--approver", "alice"];
    if again {
        base.push("--again");
    }
    let (c, out, err) = approve_on(&net.admin, soft, &base);
    assert_eq!(c, 0, "{out}{err}");
    let id = after(&format!("\n{out}"), "\nentry ").to_string();
    let (partial, approved) = (
        desk(net, &format!("fork{laptop}.partial")),
        desk(net, &format!("fork{laptop}.approved")),
    );
    let mut first = base.clone();
    first.extend(["--confirm", id.as_str(), "--out", partial.as_str()]);
    let (c, out, err) = approve_on(&net.admin, soft, &first);
    assert_eq!(c, 0, "{out}{err}");
    let mut second = vec![
        "approve",
        partial.as_str(),
        "--approver",
        "bob",
        "--confirm",
        id.as_str(),
        "--out",
        approved.as_str(),
    ];
    if again {
        second.push("--again");
    }
    let (c, out, err) = approve_on(&net.admin, soft, &second);
    assert_eq!(c, 0, "{out}{err}");
    let mut e = SignedEntry::decode(&std::fs::read(&approved).unwrap()).unwrap();
    assert_eq!(e.approvals.len(), 2);
    e.cosign = Some(
        signer
            .sign(
                b"k5r cosign",
                &e.cosign_object(),
                Rnd::fresh(&mut tools::Os),
            )
            .unwrap(),
    );
    e.encode()
}

/// A control file of `messages` on the admin's desk (inside its state directory, where
/// its daemon reads files): its path.
fn control_file(net: &Net, name: &str, messages: &[k5control::file::Message]) -> String {
    let path = desk(net, name);
    std::fs::write(&path, k5control::file::write(messages).unwrap()).unwrap();
    path
}

/// The admin's status and doctor, text and JSON.
fn status_and_doctor(m: &Machine) -> [String; 4] {
    ["status", "status --json", "doctor", "doctor --json"].map(|w| {
        let words: Vec<&str> = w.split(' ').collect();
        let (_, out, err) = m.ctl(&words);
        format!("{out}{err}")
    })
}

/// Status (text and JSON) and doctor (text and JSON) of `m` say FROZEN and carry the fork
/// alarm (control §4.2 L253).
fn says_frozen(m: &Machine, when: &str) {
    let fork_line = format!("alarm: {}", k5net_daemon::node::run::FORK_ALARM);
    let [st, sj, dt, dj] = status_and_doctor(m);
    assert!(st.contains(control::FROZEN_LINE), "{when}: status:\n{st}");
    assert!(st.contains(&fork_line), "{when}: status:\n{st}");
    assert!(
        sj.contains("\"frozen\":true"),
        "{when}: status --json:\n{sj}"
    );
    assert!(
        sj.contains(k5net_daemon::node::run::FORK_ALARM),
        "{when}: status --json:\n{sj}"
    );
    assert!(dt.contains(control::FROZEN_LINE), "{when}: doctor:\n{dt}");
    // JSON may escape the section sign: its first, plain words.
    assert!(
        dj.contains("FROZEN by a fork proof"),
        "{when}: doctor --json:\n{dj}"
    );
}

/// None of them says FROZEN or carries the fork alarm (control §4.2 L253: the alarm goes
/// when the re-root ending the freeze is applied, and a restart after that shows none).
fn says_not_frozen(m: &Machine, when: &str) {
    let [st, sj, dt, dj] = status_and_doctor(m);
    for (what, text) in [
        ("status", &st),
        ("status --json", &sj),
        ("doctor", &dt),
        ("doctor --json", &dj),
    ] {
        assert!(
            !text.contains("FROZEN") && !text.contains(k5net_daemon::node::run::FORK_ALARM),
            "{when}: {what} still says frozen:\n{text}"
        );
    }
    assert!(
        sj.contains("\"frozen\":false"),
        "{when}: status --json:\n{sj}"
    );
    assert!(dt.contains("ready; epoch "), "{when}: doctor:\n{dt}");
}

/// The re-root that ends the admin's freeze (control §4.2), made by the tools: a plan of
/// signer time alone, `reroot build` on the admin's machine (built on its head, the
/// fork's parent, as ruled (a)), both approvers' `approve`, each screen saying that it
/// ends the freeze and follows neither body; then co-signed here by the signer key, as
/// the signer would co-sign it.
fn reroot_ending_the_freeze(
    net: &Net,
    soft: &Soft,
    signer: &HybridSecret,
    time: u64,
) -> SignedEntry {
    assert!(
        roster_of(&net.admin).log().frozen().is_some(),
        "built for a frozen machine"
    );
    std::fs::write(net.desk.join("end.plan"), format!("time {time}\n")).unwrap();
    let unapproved = desk(net, "end.unapproved");
    let (c, out, err) = net.admin.tool(&[
        "reroot",
        "build",
        &desk(net, "end.plan"),
        "--out",
        &unapproved,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    for said in ["ENDS THE FREEZE at the fork on", "neither body is followed"] {
        assert!(
            out.contains(said),
            "the build's screen lacks {said:?}: {out}"
        );
    }
    let id = after(&out, "RE-ROOT entry ").to_string();
    let (partial, approved) = (desk(net, "end.partial"), desk(net, "end.approved"));
    for (file, name, out_file) in [
        (&unapproved, "alice", &partial),
        (&partial, "bob", &approved),
    ] {
        let (c, out, err) = approve_on(
            &net.admin,
            soft,
            &[
                "approve",
                file,
                "--approver",
                name,
                "--confirm",
                &id,
                "--out",
                out_file,
            ],
        );
        assert_eq!(c, 0, "{name}: {out}{err}");
        assert!(out.contains("ENDS THE FREEZE"), "{name}: {out}");
    }
    let mut e = SignedEntry::decode(&std::fs::read(&approved).unwrap()).unwrap();
    assert_eq!(e.approvals.len(), 2);
    assert_eq!(e.body.prev, roster_of(&net.admin).log().head());
    e.cosign = Some(
        signer
            .sign(
                b"k5r cosign",
                &e.cosign_object(),
                Rnd::fresh(&mut tools::Os),
            )
            .unwrap(),
    );
    e
}

/// A member daemon frozen by a fork (control §4.2 L250, L253; CN180 L1010): the two
/// approvers approve two lease changes on one parent and the signer's key co-signs both;
/// the `FORK_PROOF` of the two, imported into the admin's running daemon, freezes it.
/// Then:
/// - status (text and JSON) and doctor (text and JSON) say FROZEN and carry the fork
///   alarm;
/// - after a restart, the same: it starts frozen, and the alarm is raised again;
/// - an ordinary entry, co-signed and valid on that parent, is not applied (and the
///   approver's tool refuses to build one);
/// - a re-root of the head, approved by both and co-signed, is applied: the freeze ends,
///   status and doctor no longer say frozen, and the fork alarm is gone;
/// - after another restart, still none.
///
/// Mutations caught: "the run ignores Frozen" (its alarm never goes, and nothing says
/// frozen), "the alarms raised at the node's start not collected", "status drops the
/// frozen line".
#[test]
fn a_fork_freezes_a_member_through_restarts_and_a_reroot_ends_it() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut net, soft) = machines_with_approvers();
    founded_by_approvers(&net, &soft);
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
    ] {
        m.start();
    }
    until(
        "the signer caught up and the admin runs",
        90,
        || net.admin.ready() && net.signer.status().contains("caught up: true"),
        || net.where_all(),
    );
    let signer = {
        let key = k5net_daemon::node::run::read_signing_key(
            &net.signer.dir.join("keys"),
            k5net_daemon::node::KeyKind::Signer,
        )
        .unwrap();
        let seed: [u8; 32] = key.bytes().try_into().unwrap();
        HybridSecret::from_seed(&P, &seed).unwrap()
    };
    let head = roster_of(&net.admin).log().head();
    // Three bodies on one parent, each approved by both and co-signed.
    let a = cosigned_leases(&net, &soft, &signer, 600, false);
    let b = cosigned_leases(&net, &soft, &signer, 700, true);
    let c = cosigned_leases(&net, &soft, &signer, 800, true);
    let id = |e: &[u8]| SignedEntry::decode(e).unwrap().body.entry_id(&P);
    let (first, second) = if id(&a) < id(&b) { (a, b) } else { (b, a) };
    let (ctype, body) = k5control::frames::Frame::ForkProof(first, second).encode();
    let proof = control_file(
        &net,
        "fork.proof",
        &[k5control::file::Message { ctype, body }],
    );
    let (code, out, err) = net.admin.ctl(&["import", &proof]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.contains("1: a fork proof: the log is frozen until a re-root"),
        "{out}"
    );
    // The import is answered when the node has taken it; the state is written next.
    until(
        "the admin saved that it is frozen",
        30,
        || roster_of(&net.admin).log().frozen() == Some(head),
        || net.where_all(),
    );
    says_frozen(&net.admin, "frozen");

    // ---- A restart: frozen as it was, and the alarm raised again.
    net.admin.stop();
    net.admin.start();
    until(
        "the admin runs again",
        60,
        || net.admin.ready(),
        || net.where_all(),
    );
    assert_eq!(roster_of(&net.admin).log().frozen(), Some(head));
    says_frozen(&net.admin, "after a restart");

    // ---- An ordinary entry on that parent, co-signed and valid: not applied.
    let epoch = net.admin.saved_epoch();
    let third = control_file(
        &net,
        "third.entry",
        &k5control::file::export_entry(&P, &c).unwrap(),
    );
    let (code, out, err) = net.admin.ctl(&["import", &third]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.contains("1: ") && !out.contains("applied"),
        "an ordinary entry while frozen: {out}"
    );
    assert_eq!(net.admin.saved_epoch(), epoch, "its head did not move");
    assert_eq!(roster_of(&net.admin).log().head(), head);
    // The approver's tool builds none.
    let (c2, out, err) = approve_on(
        &net.admin,
        &soft,
        &["approve", "leases", "laptop=900", "--approver", "alice"],
    );
    assert_eq!(c2, 1, "{out}{err}");
    assert!(err.contains("frozen at a fork"), "{err}");
    says_frozen(&net.admin, "after the ordinary entry");

    // ---- A re-root of the head: the freeze ends, and with it the alarm.
    let reroot = reroot_ending_the_freeze(&net, &soft, &signer, 10_000);
    let reroot_id = reroot.body.entry_id(&P);
    let file = control_file(
        &net,
        "end.reroot",
        &k5control::file::export_entry(&P, &reroot.encode()).unwrap(),
    );
    let (code, out, err) = net.admin.ctl(&["import", &file]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("1: applied"), "the re-root: {out}");
    until(
        "the admin saved the re-root, no longer frozen",
        30,
        || {
            let r = roster_of(&net.admin);
            r.log().last_reroot() == reroot_id && r.log().frozen().is_none()
        },
        || net.where_all(),
    );
    says_not_frozen(&net.admin, "after the re-root");

    // ---- Another restart (CN180 L1010): still none.
    net.admin.stop();
    net.admin.start();
    until(
        "the admin runs again after the re-root",
        60,
        || net.admin.ready(),
        || net.where_all(),
    );
    assert_eq!(roster_of(&net.admin).log().last_reroot(), reroot_id);
    says_not_frozen(&net.admin, "after a restart after the re-root");
    net.end();
}

// ---------------------------------------------------------------------------------------
// A removal through real daemons (control draft 139, §6.3 rule 6 and §2.4, row CN198).

/// What a node says once when it is not in the roster it holds (`REMOVED`,
/// crates/k5-node/src/node/device.rs).
const REMOVED_SAID: &str = "this machine is not in the roster it holds: it is removed and admits \
                            no one, a hub included; it comes back only by joining again with a \
                            new device key";

/// How long the removed machine is watched after the step that removed it: K5P's
/// renewal and back-off (K5P §5, §9.1) would have it start a handshake with a hub
/// within that time. A session is renewed at `REKEY_AFTER` (120 s from its start, the
/// responder at 135 s) when there is something to send, and at `DEAD_AFTER` (15 s with
/// nothing authenticated after a non-empty packet) at once; an INIT goes at 0 s, 1 s and
/// 3 s of an attempt, the next attempt after a back-off of 1 s doubling to 60 s. 150 s
/// covers a session that began just before the removal: its `REKEY_AFTER` and its first
/// attempt's three INITs and give-up at 5 s, with 25 s to spare.
const AFTER_REMOVAL: Duration = Duration::from_secs(150);

/// How long the removed machine is watched after a restart: a member that starts
/// admits its hubs and sends each an INIT at once, again at 1 s and 3 s (K5P §9.1),
/// and the next attempt after a back-off of 1 s, 2 s, 4 s…: 30 s holds several.
const AFTER_RESTART: Duration = Duration::from_secs(30);

/// The packet types that start or carry a handshake's first message (K5P §4): an INIT,
/// a fragment of one, and a cookie request.
fn starts_a_handshake(r: &k5net_daemon::trace::Record) -> bool {
    matches!(r.head[0], 0x01 | 0x05 | 0x07)
}

/// Every datagram one daemon's data loop sends and receives from the moment it is
/// watched (its `k5net trace` ring, read every 20 ms into a list). None may be lost.
struct Watch {
    seen: Arc<Mutex<Vec<k5net_daemon::trace::Record>>>,
    lost: Arc<std::sync::atomic::AtomicU64>,
    stop: Arc<AtomicBool>,
    reading: Option<JoinHandle<()>>,
    ring: Arc<k5net_daemon::trace::TraceRing>,
    name: &'static str,
}

impl Watch {
    fn on(m: &Machine) -> Watch {
        let ring = m.daemon().live().expect("running").observer.trace();
        let mut after = ring.start();
        let seen: Arc<Mutex<Vec<k5net_daemon::trace::Record>>> = Default::default();
        let lost: Arc<std::sync::atomic::AtomicU64> = Default::default();
        let stop = Arc::new(AtomicBool::new(false));
        let reading = {
            let (ring, seen, lost, stop) = (
                Arc::clone(&ring),
                Arc::clone(&seen),
                Arc::clone(&lost),
                Arc::clone(&stop),
            );
            std::thread::spawn(move || {
                loop {
                    let last_pass = stop.load(Ordering::SeqCst);
                    let mut got = Vec::new();
                    let (last, n) = ring.read(after, &mut got);
                    after = last;
                    lost.fetch_add(n, Ordering::SeqCst);
                    seen.lock().unwrap().extend(got);
                    if last_pass {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            })
        };
        Watch {
            seen,
            lost,
            stop,
            reading: Some(reading),
            ring,
            name: m.name,
        }
    }

    /// Where the next record will be in the list.
    fn mark(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// The records from `from` on.
    fn since(&self, from: usize) -> Vec<k5net_daemon::trace::Record> {
        let lost = self.lost.load(Ordering::SeqCst);
        assert_eq!(lost, 0, "{}: the trace lost {lost} record(s)", self.name);
        self.seen.lock().unwrap()[from..].to_vec()
    }

    fn off(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(r) = self.reading.take() {
            r.join().unwrap();
        }
        self.ring.stop();
    }
}

/// The ports of a daemon's sockets (every machine is on loopback: a port is a machine's).
fn ports_of(m: &Machine) -> Vec<u16> {
    let live = m.daemon().live().expect("running");
    let mut ports: Vec<u16> = live
        .observer
        .lane_sockets()
        .into_iter()
        .flatten()
        .map(|a| a.port())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    assert!(!ports.is_empty(), "{}: no socket", m.name);
    ports
}

/// Records received from one of `ports`, and of them those that start a handshake.
fn from_ports(recs: &[k5net_daemon::trace::Record], ports: &[u16]) -> (usize, usize) {
    let from: Vec<_> = recs
        .iter()
        .filter(|r| !r.out && ports.contains(&r.remote.port()))
        .collect();
    let starts = from.iter().filter(|r| starts_a_handshake(r)).count();
    (from.len(), starts)
}

/// The peers `m`'s data loop holds, and of them those it holds a session with.
fn peers_of(m: &Machine) -> (Vec<[u8; 16]>, Vec<[u8; 16]>) {
    let live = m.daemon().live().expect("running");
    let peers = live.observer.peers();
    (
        peers.iter().map(|p| p.id).collect(),
        peers
            .iter()
            .filter(|p| p.session.is_some())
            .map(|p| p.id)
            .collect(),
    )
}

/// Lines of the captured log that say the node is removed.
fn removed_lines(lines: &[String]) -> Vec<&String> {
    lines
        .iter()
        .filter(|l| l.contains("event=node-alarm") && l.contains(REMOVED_SAID))
        .collect()
}

/// CN198 (a) and CN199 (a) through real daemons: a member M, holding sessions with both
/// hubs and with a member Q (the admin's machine), is removed by a real `0x02` (one
/// token, as the network's `remove-need 1` asks). Each hub and Q sends M the entry and
/// then its `HEAD` before it erases its end (control §2.4, draft 140), so **M saves the
/// removal with nothing carried to it by hand**, and:
/// 1. in the step that removes it, M's daemon forgets every peer, its hubs included:
///    its data loop holds no peer and no session, `k5net status` names none, and over
///    the window below it seals and opens nothing;
/// 2. for [`AFTER_REMOVAL`] M sends no datagram that starts a handshake (an INIT, a
///    fragment of one or a cookie request) to anyone, the node asks for no handshake,
///    and neither hub receives anything from M's sockets;
/// 3. the log says once that M is removed, and M's alarms hold it once;
/// 4. both hubs and Q erase their end with M, and Q's sessions with the hubs go on
///    carrying traffic;
/// 5. M's daemon started again admits no one, starts no handshake for
///    [`AFTER_RESTART`] and says once more that it is removed.
///
/// (Until draft 140 nothing carried the entry to M: the hubs and Q erased first, and
/// this test gave it to M with `k5net import`. That is now the next test's case.)
#[test]
fn a_removed_member_forgets_its_hubs_and_starts_no_handshake_through_real_daemons() {
    removal_through_real_daemons(false);
}

/// The stated limit of control §2.4 (draft 140), through real daemons: a machine that
/// missed every copy. M's daemon is stopped before the removal is made and started
/// after it. Each copy the hubs and Q sent went to a machine that was not there, and
/// nothing admits M now: it starts handshakes that no hub answers, stays at epoch 0, a
/// member of the roster it holds, and says nothing. Then the removal is carried to it by
/// hand, with `k5net import`, and 1 to 4 above hold from that step (5, the restart, is
/// the first test's).
#[test]
fn a_removed_member_that_missed_every_copy_learns_of_it_by_import_through_real_daemons() {
    removal_through_real_daemons(true);
}

/// The two tests above: `missed` is the second.
fn removal_through_real_daemons(missed: bool) {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _log = Captured::on();
    let mut net = machines();
    // M is the joiner's machine, a member of entry 0 as `guest` (role server); Q is the
    // admin's machine.
    let rec = net.desk.join("joiner.record");
    let (c, out, err) = net
        .joiner
        .tool(&["network", "record", rec.to_str().unwrap()]);
    assert_eq!(c, 0, "{out}{err}");
    let conf = net.desk.join("network.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let signer_line = "member signer.record sig signer 198.18.0.23 2001:2:0:23::1\n";
    assert!(text.contains(signer_line), "{text}");
    std::fs::write(
        &conf,
        text.replace(
            signer_line,
            &format!(
                "{signer_line}member joiner.record guest server 198.18.0.177 2001:2:0:4077::1\n"
            ),
        ),
    )
    .unwrap();
    founded(&net);
    let (c, out, err) = net
        .joiner
        .tool(&["network", "start", &desk(&net, "lab.entry0")]);
    assert_eq!(c, 0, "{out}{err}");
    assert_eq!(net.joiner.saved_epoch(), Some(0));

    // The hubs first, watched from their start, so that M's first INIT is seen at them:
    // the proof that a watch on a hub sees what M sends it.
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
    ] {
        m.start();
    }
    let hub_watch = [Watch::on(&net.hub_a), Watch::on(&net.hub_b)];
    net.joiner.start();
    let m_watch = Watch::on(&net.joiner);
    let (hub_a, hub_b, q, m) = (net.hub_a.id, net.hub_b.id, net.admin.id, net.joiner.id);
    until(
        "every machine runs, the signer caught up, and M holds a session with both hubs",
        90,
        || {
            net.all().iter().all(|m| m.ready())
                && net.signer.status().contains("caught up: true")
                && session_and_want(&net.joiner, &hub_a).0
                && session_and_want(&net.joiner, &hub_b).0
        },
        || net.where_all(),
    );
    let mut m_ports = ports_of(&net.joiner);
    for (w, hub) in hub_watch.iter().zip([&net.hub_a, &net.hub_b]) {
        let (_, starts) = from_ports(&w.since(0), &m_ports);
        assert!(
            starts > 0,
            "{}: no INIT seen from M's sockets {m_ports:?} at its start: the watch sees \
             nothing of M",
            hub.name
        );
    }
    // M and Q make a session: a packet from Q reaches M.
    assert!(
        udp_reaches(&net.admin, &net.joiner, 5353, 60),
        "no UDP packet from Q reached M before the removal\n{}",
        net.where_all()
    );
    until(
        "M holds a session with Q, and each hub and Q one with M",
        30,
        || {
            session_and_want(&net.joiner, &q).0
                && session_and_want(&net.admin, &m).0
                && session_and_want(&net.hub_a, &m).0
                && session_and_want(&net.hub_b, &m).0
        },
        || net.where_all(),
    );
    let (mut m_peers, m_sessions) = peers_of(&net.joiner);
    for (who, id) in [("hub A", hub_a), ("hub B", hub_b), ("Q", q)] {
        assert!(m_sessions.contains(&id), "M holds no session with {who}");
    }
    let mut forgotten_before = {
        let live = net.joiner.daemon().live().expect("running");
        live.observer.node_counts().forgotten
    };
    assert!(
        removed_lines(&k5net_daemon::log::take()).is_empty(),
        "a removal said before the removal"
    );

    // ---- The removal: one token, approved on the admin's machine and published.
    let remove_m = |net: &Net| {
        let t1 = desk(net, "t1");
        let (c, out, err) = net
            .admin
            .tool(&["approve", "remove", "guest", "--token", &t1]);
        assert_eq!(c, 0, "{out}{err}");
        assert!(out.contains("REMOVES guest (server"), "{out}");
        assert!(out.contains("needs 1 token approval "), "{out}");
        let entry = after(&out, "\nentry ").to_string();
        let removal = desk(net, "remove-m.approved");
        let (c, out, err) = net.admin.tool(&[
            "approve",
            "remove",
            "guest",
            "--token",
            &t1,
            "--confirm",
            &entry,
            "--out",
            &removal,
        ]);
        assert_eq!(c, 0, "{out}{err}");
        let (c, out, err) = net
            .admin
            .ctl(&["publish", "23", &format!("{removal}.submit")]);
        assert_eq!(c, 0, "{out}{err}");
        until(
            "both hubs and Q saved the removal",
            60,
            || {
                [&net.hub_a, &net.hub_b, &net.admin]
                    .iter()
                    .all(|m| m.saved_epoch() == Some(1))
            },
            || net.where_all(),
        );
    };
    let m_watch = if missed {
        // M's daemon is down while the removal is made: every copy sent to it is lost.
        m_watch.off();
        net.joiner.stop();
        remove_m(&net);
        let hub_from = [hub_watch[0].mark(), hub_watch[1].mark()];
        net.joiner.start();
        let m_watch = Watch::on(&net.joiner);
        until(
            "M started again runs, and each hub has seen it start a handshake",
            90,
            || {
                net.joiner.ready() && {
                    let ports = ports_of(&net.joiner);
                    hub_watch
                        .iter()
                        .zip(&hub_from)
                        .all(|(w, from)| from_ports(&w.since(*from), &ports).1 > 0)
                }
            },
            || net.where_all(),
        );
        m_ports = ports_of(&net.joiner);
        // Nothing admits it (K5P §2): it holds no session, is still at epoch 0, a
        // member of the roster it holds, and has said nothing.
        assert_eq!(
            net.joiner.saved_epoch(),
            Some(0),
            "M, down when every copy was sent, saved the removal with nothing carried to it"
        );
        assert!(
            removed_lines(&k5net_daemon::log::take()).is_empty()
                && !net.joiner.alarms().iter().any(|a| a == REMOVED_SAID),
            "M said that it is removed before the entry was carried to it"
        );
        for hub in [&net.hub_a, &net.hub_b] {
            assert!(
                !session_and_want(hub, &m).0,
                "{}: a session with a removed machine",
                hub.name
            );
        }
        let (peers, sessions) = peers_of(&net.joiner);
        assert!(sessions.is_empty(), "M holds a session: nothing admits it");
        assert!(
            !peers.is_empty(),
            "M admits the peers of the roster it holds until it is given the removal"
        );
        m_peers = peers;
        forgotten_before = {
            let live = net.joiner.daemon().live().expect("running");
            live.observer.node_counts().forgotten
        };
        // So a machine that missed every copy learns by hand (and so does one that is
        // behind): the head's entry, exported from hub A's saved log, carried to M and
        // given to `k5net import`.
        let log = roster_of(&net.hub_a);
        let bytes = log
            .log()
            .entry_bytes(&log.log().head())
            .expect("the head's entry");
        let file = net.joiner.dir.join("removal.entry");
        std::fs::write(
            &file,
            k5control::file::write(&k5control::file::export_entry(&P, &bytes).unwrap()).unwrap(),
        )
        .unwrap();
        let (c, out, err) = net.joiner.ctl(&["import", file.to_str().unwrap()]);
        assert_eq!(c, 0, "{out}{err}");
        assert!(out.contains("1: applied"), "M's import: {out}");
        m_watch
    } else {
        // Carried by the daemons alone: each hub and Q sent M the entry and its `HEAD`
        // before it erased its end (control §2.4, draft 140).
        remove_m(&net);
        m_watch
    };
    until(
        "M saved the removal",
        30,
        || net.joiner.saved_epoch() == Some(1),
        || net.where_all(),
    );

    // ---- 1. M forgets every peer it held, its hubs included.
    until(
        "M's data loop holds no peer",
        10,
        || peers_of(&net.joiner).0.is_empty(),
        || format!("{}\n{}", net.joiner.ctl(&["status"]).1, net.where_all()),
    );
    let (forgotten, admitted, listed) = {
        let d = net.joiner.daemon();
        let live = d.live().expect("running");
        let view = d.node_view().expect("a node");
        (
            live.observer.node_counts().forgotten - forgotten_before,
            view.admitted.len(),
            view.forgotten.iter().copied().collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        forgotten,
        m_peers.len() as u64,
        "M's data loop forgot {forgotten} peer(s), not each of the {} it held",
        m_peers.len()
    );
    assert_eq!(admitted, 0, "M's node still admits {admitted} peer(s)");
    for (who, id) in [("hub A", hub_a), ("hub B", hub_b), ("Q", q)] {
        assert!(listed.contains(&id), "M's node did not forget {who}");
    }
    let (c, status, err) = net.joiner.ctl(&["status"]);
    assert_eq!(c, 0, "{status}{err}");
    for id in [hub_a, hub_b, q] {
        assert!(
            !status.contains(&format!("peer {}", hex::encode(&id))),
            "M's status names a peer:\n{status}"
        );
    }
    // ---- 4. The hubs and Q erase their end with M.
    until(
        "both hubs and Q hold no session with M",
        10,
        || {
            [&net.hub_a, &net.hub_b, &net.admin]
                .iter()
                .all(|h| !session_and_want(h, &m).0)
        },
        || net.where_all(),
    );

    // ---- 2. The window: nothing from M starts a handshake, and the hubs get nothing.
    // The watches are read every 20 ms: a second after the step, every record of it is in.
    std::thread::sleep(Duration::from_secs(1));
    let m_from = m_watch.mark();
    let hub_from = [hub_watch[0].mark(), hub_watch[1].mark()];
    let stats = |m: &Machine| {
        let live = m.daemon().live().expect("running");
        let s = live.observer.stats();
        (
            s.sealed,
            s.opened,
            live.observer.node_counts().handshakes_asked,
        )
    };
    let m_before = stats(&net.joiner);
    let q_frames = |net: &Net| {
        let live = net.admin.daemon().live().expect("running");
        live.observer.node_counts().frames
    };
    let q_frames_before = q_frames(&net);
    let q_ports = ports_of(&net.admin);
    std::thread::sleep(AFTER_REMOVAL);
    let m_sent: Vec<_> = m_watch
        .since(m_from)
        .into_iter()
        .filter(|r| r.out)
        .collect();
    let m_starts: Vec<String> = m_sent
        .iter()
        .filter(|r| starts_a_handshake(r))
        .map(|r| format!("{} to {} at {} ms", r.kind(), r.remote, r.at_ms))
        .collect();
    assert!(
        m_starts.is_empty(),
        "over {AFTER_REMOVAL:?} after its removal M sent {} datagram(s) that start a \
         handshake:\n{}",
        m_starts.len(),
        m_starts.join("\n")
    );
    for (w, (from, hub)) in hub_watch
        .iter()
        .zip(hub_from.iter().zip([&net.hub_a, &net.hub_b]))
    {
        let recs = w.since(*from);
        let (any, starts) = from_ports(&recs, &m_ports);
        assert_eq!(
            (any, starts),
            (0, 0),
            "{}: over {AFTER_REMOVAL:?} after M's removal it received (datagrams, of them \
             handshake starts) from M's sockets",
            hub.name
        );
        // ---- 4. Q's sessions with the hubs carry traffic meanwhile.
        let (from_q, _) = from_ports(&recs, &q_ports);
        assert!(
            from_q > 0,
            "{}: nothing from Q over {AFTER_REMOVAL:?}\n{}",
            hub.name,
            net.where_all()
        );
    }
    let m_after = stats(&net.joiner);
    assert_eq!(
        m_after, m_before,
        "M's (sealed, opened, handshakes asked) moved over the window"
    );
    assert!(
        peers_of(&net.joiner).0.is_empty(),
        "M's data loop holds a peer again"
    );
    for (who, hub) in [("hub A", hub_a), ("hub B", hub_b)] {
        assert!(
            session_and_want(&net.admin, &hub).0,
            "Q lost its session with {who}\n{}",
            net.where_all()
        );
    }
    assert!(
        q_frames(&net) > q_frames_before,
        "Q's node was handed no control frame over the window"
    );

    // ---- 3. Said once.
    let lines = k5net_daemon::log::take();
    let said = removed_lines(&lines);
    assert_eq!(
        said.len(),
        1,
        "the removal said {} times: {said:?}",
        said.len()
    );
    for m in net.all() {
        let n = m
            .alarms()
            .iter()
            .filter(|a| a.as_str() == REMOVED_SAID)
            .count();
        let want = usize::from(m.name == "joiner");
        assert_eq!(n, want, "{}: the removal in {n} alarm(s)", m.name);
    }

    if missed {
        m_watch.off();
        for w in hub_watch {
            w.off();
        }
        net.end();
        return;
    }

    // ---- 5. M started again: it admits no one, starts no handshake, and says it again.
    m_watch.off();
    net.joiner.stop();
    let _ = k5net_daemon::log::take();
    let hub_from = [hub_watch[0].mark(), hub_watch[1].mark()];
    net.joiner.start();
    let m_watch = Watch::on(&net.joiner);
    until(
        "M started again says that it is removed",
        30,
        || net.joiner.alarms().iter().any(|a| a == REMOVED_SAID),
        || net.where_all(),
    );
    let m_ports = ports_of(&net.joiner);
    std::thread::sleep(AFTER_RESTART);
    let m_starts: Vec<String> = m_watch
        .since(0)
        .iter()
        .filter(|r| r.out && starts_a_handshake(r))
        .map(|r| format!("{} to {} at {} ms", r.kind(), r.remote, r.at_ms))
        .collect();
    assert!(
        m_starts.is_empty(),
        "M started again sent {} datagram(s) that start a handshake:\n{}",
        m_starts.len(),
        m_starts.join("\n")
    );
    for (w, (from, hub)) in hub_watch
        .iter()
        .zip(hub_from.iter().zip([&net.hub_a, &net.hub_b]))
    {
        let (any, starts) = from_ports(&w.since(*from), &m_ports);
        assert_eq!(
            (any, starts),
            (0, 0),
            "{}: after M's restart it received (datagrams, of them handshake starts) from \
             M's sockets",
            hub.name
        );
    }
    let (peers, admitted, asked, admitted_new) = {
        let d = net.joiner.daemon();
        let live = d.live().expect("running");
        let view = d.node_view().expect("a node");
        let counts = live.observer.node_counts();
        (
            live.observer.peers().len(),
            view.admitted.len(),
            counts.handshakes_asked,
            counts.admitted_new,
        )
    };
    assert_eq!(
        (peers, admitted, admitted_new, asked),
        (0, 0, 0, 0),
        "M started again: (peers, admitted, added by an admit, handshakes asked)"
    );
    let lines = k5net_daemon::log::take();
    let said = removed_lines(&lines);
    assert_eq!(
        said.len(),
        1,
        "after the restart the removal said {} times: {said:?}",
        said.len()
    );
    let n = net
        .joiner
        .alarms()
        .iter()
        .filter(|a| a.as_str() == REMOVED_SAID)
        .count();
    assert_eq!(n, 1, "M started again: the removal in {n} alarm(s)");
    m_watch.off();
    for w in hub_watch {
        w.off();
    }
    net.end();
}

// ---------------------------------------------------------------------------------------
// A device key replacement through whole daemon processes (control §3.4, change `0x04`;
// control draft 140, §2.4; K5P draft 102).
//
// A replaced machine's daemon ends its process with `run::RESTART_STATUS` (75), and the
// service manager starts it again (the systemd unit's `RestartForceExitStatus=75`,
// `RestartSec=2`; launchd's `KeepAlive`). The harness above runs every daemon inside the
// test's own process, where that exit would end the test runner: `Daemon::with_control`
// gives its control thread `std::process::exit` (`node::run::Settings::new`). So the
// machine whose key is replaced runs here as a process of its own: this test binary run
// again on the same test (`--exact`), with `DAEMON_CHILD` naming the machine's
// directory. The child is `Machine::start` unchanged, from what is on the machine's disk,
// and its exit is the real `std::process::exit(75)`. The test plays the service manager
// ([`Supervised`]): it starts the child again on 75, after `RESTART_AFTER`, and on
// nothing else. It reads the child through its control socket (`k5net status --json`),
// and the other machines in-process as above.

/// The variable that makes a run of this binary a daemon child: the machine's directory.
const DAEMON_CHILD: &str = "K5NET_TEST_DAEMON_DIR";

/// The address map a child reads (`<real> <path>` a line), beside its configuration.
const CHILD_MAP: &str = "address-map";

/// The systemd unit's `RestartSec=2` (src/units/k5net.service): how long the service
/// manager waits before it starts a daemon that exited with the restart status again.
const RESTART_AFTER: Duration = Duration::from_secs(2);

// ---- Diagnosis only (branch rotation-diag): what each daemon sent and received, and its
// peers' state, on the wall clock so that two processes' records can be merged.

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn diag_append(path: &Path, line: &str) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    let _ = f.write_all(format!("{line}\n").as_bytes());
}

/// Every datagram `daemon`'s loop sends and receives, and every change of its peers'
/// state (each peer's session kind, handshakes and want; the node's admitted list; the
/// endpoint's counters), each line at its wall-clock time, into `path` (written line by
/// line, so a process that exits keeps all it wrote).
fn diag_watch(
    daemon: Arc<Mutex<Daemon<Stand>>>,
    path: PathBuf,
    who: String,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let (ring, off) = {
            let d = daemon.lock().unwrap();
            let live = d.live().expect("running");
            (live.observer.trace(), wall_ms() - d.now_ms() as i64)
        };
        let mut after = ring.start();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        let h8 = |id: &[u8; 16]| hex::encode(&id[..4]);
        let mut last = String::new();
        loop {
            let mut got = Vec::new();
            let (l, lost) = ring.read(after, &mut got);
            after = l;
            let mut text = String::new();
            if lost > 0 {
                text.push_str(&format!("{} {who} LOST {lost} records\n", wall_ms()));
            }
            for r in &got {
                text.push_str(&format!(
                    "{} {who} {} {} {} len {} lane {}\n",
                    r.at_ms as i64 + off,
                    if r.out { "sent" } else { "got" },
                    r.kind(),
                    r.remote,
                    r.len,
                    r.lane
                ));
            }
            let state = {
                let d = daemon.lock().unwrap();
                let Some(live) = d.live() else {
                    break;
                };
                let peers: Vec<String> = live
                    .observer
                    .peers()
                    .iter()
                    .map(|p| {
                        let k3 = |x: &Option<[u8; 8]>| {
                            x.map_or("-".to_string(), |x| hex::encode(&x[..3]))
                        };
                        let pk = p.pair_key.as_ref().map_or("-".to_string(), |k| {
                            format!(
                                "{}/cur{}/prev{}/pend{}{}",
                                if k.refresher { "R" } else { "O" },
                                k3(&k.current),
                                k3(&k.previous),
                                k3(&k.pending),
                                if k.done { "/done" } else { "" }
                            )
                        });
                        format!(
                            "{}:{:?}:hs{}:{}{}:pk[{pk}]",
                            h8(&p.id),
                            p.session,
                            p.counts.handshakes,
                            if p.wants { "wants" } else { "-" },
                            if p.previous { ":prev" } else { "" }
                        )
                    })
                    .collect();
                let admitted: Vec<String> = d
                    .node_view()
                    .map(|v| v.admitted.keys().map(&h8).collect())
                    .unwrap_or_default();
                let st = live.observer.stats();
                format!(
                    "peers [{}] admitted [{}] asked {} redials {} withdrawn {} pk_alarms {} \
                     ready {} counters {:?}",
                    peers.join(" "),
                    admitted.join(","),
                    live.observer.node_counts().handshakes_asked,
                    st.hub_redials,
                    st.wants_withdrawn,
                    live.observer.node_counts().pair_key_alarms,
                    d.node_view().is_some_and(|v| v.ready),
                    live.observer.endpoint_counters()
                )
            };
            if state != last {
                text.push_str(&format!("{} {who} STATE {state}\n", wall_ms()));
                last = state;
            }
            if !text.is_empty() {
                let _ = f.write_all(text.as_bytes());
            }
            if stop.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        ring.stop();
    })
}

/// The merged diagnosis of `dir` (every `diag-*.log`), from `from` to `to` (wall ms),
/// printed with the prefix `DIAG`.
fn diag_print(dir: &Path, from: i64, to: i64, legend: &str, logs: &[String]) {
    let mut lines: Vec<(i64, String)> = Vec::new();
    // Log lines (`ts=<seconds>.<ms> …`): the test process's (every in-process daemon,
    // "P") and each run of the child's ("Hlog").
    let ts_of = |l: &str| -> Option<i64> {
        let t = l.strip_prefix("ts=")?.split(' ').next()?;
        Some((t.parse::<f64>().ok()? * 1000.0) as i64)
    };
    for l in logs {
        if let Some(t) = ts_of(l)
            && t >= from
            && t <= to
        {
            lines.push((t, format!("{t} Plog {l}")));
        }
    }
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if !(name.starts_with("daemon-") && name.ends_with(".log")) {
            continue;
        }
        for l in std::fs::read_to_string(&p).unwrap().lines() {
            let l = l.split_once("... ").map_or(l, |x| x.1);
            if let Some(t) = ts_of(l)
                && t >= from
                && t <= to
            {
                lines.push((t, format!("{t} Hlog({name}) {l}")));
            }
        }
    }
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if !(name.starts_with("diag-") && name.ends_with(".log")) {
            continue;
        }
        for l in std::fs::read_to_string(&p).unwrap().lines() {
            let Some(t) = l.split(' ').next().and_then(|t| t.parse::<i64>().ok()) else {
                continue;
            };
            if t >= from && t <= to {
                lines.push((t, l.to_string()));
            }
        }
    }
    lines.sort_by_key(|x| x.0);
    eprintln!("DIAG BEGIN {legend}");
    for (t, l) in lines.iter().take(4000) {
        let rest = l.split_once(' ').map_or("", |x| x.1);
        eprintln!("DIAG {:+8} {rest}", t - from);
    }
    eprintln!("DIAG END ({} lines)", lines.len());
}

/// Each of the three tests below begins here: in a daemon child, this never returns.
fn daemon_child_if_asked() {
    if let Some(dir) = std::env::var_os(DAEMON_CHILD) {
        daemon_child(PathBuf::from(dir));
    }
}

/// The daemon child: the machine of `dir` started from its disk, as its device key on
/// that disk gives its `peer_id` (what `k5net run` reads at a start), until its standard
/// input ends (the service manager's stop) or its control thread ends the process.
fn daemon_child(dir: PathBuf) -> ! {
    let conf = dir.join("k5net.conf");
    let cfg = run::read_config(&conf).expect("the child's configuration");
    let map: Vec<(SocketAddr, SocketAddr)> = std::fs::read_to_string(dir.join(CHILD_MAP))
        .expect("the child's address map")
        .lines()
        .map(|l| {
            let (real, path) = l.split_once(' ').expect("<real> <path>");
            (real.parse().unwrap(), path.parse().unwrap())
        })
        .collect();
    let id = started_as(&dir);
    let mut m = Machine {
        name: "child",
        role: match cfg.role {
            k5net_daemon::config::Role::Hub => Role::Hub,
            k5net_daemon::config::Role::Member => Role::Member,
            k5net_daemon::config::Role::Signer => Role::Signer,
        },
        dir,
        conf,
        address: "",
        real: *cfg.listen.first().expect("a listen address"),
        virt: "0.0.0.0:0".parse().unwrap(),
        map,
        id,
        up: None,
    };
    // The debug lines too: what the data loop held unsent at a `Forget` and at its exit
    // (`forget-control-wait`, `exit-control-report`).
    k5net_daemon::log::set_level(k5net_daemon::config::Level::Debug);
    m.start();
    eprintln!("daemon child up as {}", hex::encode(&id));
    // Its control thread's counters (the frames it sent, and those refused for want of a
    // session), each change at its wall-clock time, into a file of its own: what a run
    // that exits did before its end ([`child_control`]).
    let daemon = Arc::clone(&m.up.as_ref().expect("running").daemon);
    let file = m.dir.join(format!("control-{}.log", std::process::id()));
    std::thread::spawn(move || {
        let mut last = String::new();
        loop {
            let now = daemon
                .lock()
                .unwrap()
                .node_view()
                .map(|v| k5net_daemon::node::run::summary(&v));
            if let Some(now) = now
                && now != last
            {
                let wall = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis();
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&file)
                    .unwrap();
                let _ = f.write_all(format!("{wall} {now}\n").as_bytes());
                last = now;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let pid = std::process::id();
    let _diag = diag_watch(
        Arc::clone(&m.up.as_ref().unwrap().daemon),
        m.dir.join(format!("diag-hub-{pid}.log")),
        format!("H{pid}"),
        Arc::new(AtomicBool::new(false)),
    );
    let mut rest = Vec::new();
    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut rest);
    std::process::exit(0);
}

/// The `peer_id` a start takes, as `k5net run` reads it (src/run.rs, `daemon_main` and
/// `finish_device_promotion`): the device key's; but if the key file names another that
/// is the next device key's, the promotion a stop cut between its two writes is finished
/// here (the next key renamed over the device key) and that one is taken.
fn started_as(dir: &Path) -> [u8; 16] {
    let me = run_device_id(dir);
    let Ok(file) = keyfile::load(&keyfile::path(dir)) else {
        return me;
    };
    if file.peer_id == me {
        return me;
    }
    let keys = dir.join("keys");
    let next = tools::rekey::next_device_public(&P, &keys)
        .ok()
        .map(|k| k5control::state::peer_id(&P, &k));
    if next != Some(file.peer_id) {
        return me;
    }
    k5net_daemon::node::run::promote_next_device_key(&keys).expect("the promotion finished");
    eprintln!("daemon child: the device key promotion finished at the start");
    file.peer_id
}

/// One start or end of a supervised child: when, and for an end its status and whether
/// the operator asked for it.
#[derive(Clone, Debug)]
enum Run {
    Started(Instant),
    Ended(Instant, Option<i32>, bool),
}

#[derive(Default)]
struct SupervisorState {
    stdin: Mutex<Option<std::process::ChildStdin>>,
    stopping: AtomicBool,
    operator: AtomicBool,
    /// The test holds the next start after the restart status until it lets it go
    /// ([`Supervised::hold_restart`]).
    hold: AtomicBool,
    runs: Mutex<Vec<Run>>,
}

/// A machine's daemon as a process of its own under a stand-in service manager: started
/// again after [`RESTART_AFTER`] when it exits with the restart status, and on nothing
/// else (any other end is recorded and left, for the test to fail on).
struct Supervised {
    name: &'static str,
    socket: PathBuf,
    state: Arc<SupervisorState>,
    manager: Option<JoinHandle<()>>,
}

impl Supervised {
    /// `m`'s daemon, as a child of this test binary run on `test`.
    fn start(m: &Machine, test: &'static str) -> Supervised {
        let map: String = m.map.iter().map(|(r, p)| format!("{r} {p}\n")).collect();
        std::fs::write(m.dir.join(CHILD_MAP), map).unwrap();
        let state: Arc<SupervisorState> = Arc::default();
        let (st, dir) = (Arc::clone(&state), m.dir.clone());
        let exe = std::env::current_exe().expect("this test binary");
        let manager = std::thread::spawn(move || {
            let mut n = 0;
            loop {
                if st.stopping.load(Ordering::SeqCst) {
                    break;
                }
                let log = std::fs::File::create(dir.join(format!("daemon-{n}.log"))).unwrap();
                let mut child = std::process::Command::new(&exe)
                    .args([test, "--exact", "--nocapture", "--test-threads=1"])
                    .env(DAEMON_CHILD, &dir)
                    .stdin(std::process::Stdio::piped())
                    .stdout(log.try_clone().unwrap())
                    .stderr(log)
                    .spawn()
                    .expect("the daemon child");
                *st.stdin.lock().unwrap() = child.stdin.take();
                st.runs.lock().unwrap().push(Run::Started(Instant::now()));
                diag_append(
                    &dir.join("diag-supervisor.log"),
                    &format!(
                        "{} SUPERVISOR started run {n} pid {}",
                        wall_ms(),
                        child.id()
                    ),
                );
                let status = child.wait().expect("the daemon child's end");
                let operator = st.operator.swap(false, Ordering::SeqCst);
                st.runs
                    .lock()
                    .unwrap()
                    .push(Run::Ended(Instant::now(), status.code(), operator));
                diag_append(
                    &dir.join("diag-supervisor.log"),
                    &format!(
                        "{} SUPERVISOR run {n} ended {:?} operator {operator}",
                        wall_ms(),
                        status.code()
                    ),
                );
                n += 1;
                if st.stopping.load(Ordering::SeqCst) {
                    break;
                }
                if operator {
                    continue;
                }
                if status.code() == Some(run::RESTART_STATUS) {
                    std::thread::sleep(RESTART_AFTER);
                    while st.hold.load(Ordering::SeqCst) && !st.stopping.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    continue;
                }
                break;
            }
        });
        Supervised {
            name: m.name,
            socket: m.socket(),
            state,
            manager: Some(manager),
        }
    }

    /// From now on, a start after the restart status waits (beyond [`RESTART_AFTER`])
    /// until [`release_restart`](Self::release_restart): while the daemon is down, what
    /// the other machines hold can have come from its last run alone.
    fn hold_restart(&self) {
        self.state.hold.store(true, Ordering::SeqCst);
    }

    /// The held start goes ahead.
    fn release_restart(&self) {
        self.state.hold.store(false, Ordering::SeqCst);
    }

    /// The operator's restart (`systemctl restart k5net`): the daemon is stopped and
    /// started again at once.
    fn restart(&self) {
        self.state.operator.store(true, Ordering::SeqCst);
        drop(self.state.stdin.lock().unwrap().take());
    }

    fn runs(&self) -> Vec<Run> {
        self.state.runs.lock().unwrap().clone()
    }

    /// The ends the operator did not ask for: their instants and statuses.
    fn exits(&self) -> Vec<(Instant, Option<i32>)> {
        self.runs()
            .into_iter()
            .filter_map(|r| match r {
                Run::Ended(at, code, false) => Some((at, code)),
                _ => None,
            })
            .collect()
    }

    /// The instant of the last start.
    fn last_start(&self) -> Option<Instant> {
        self.runs().into_iter().rev().find_map(|r| match r {
            Run::Started(at) => Some(at),
            Run::Ended(..) => None,
        })
    }

    /// Whether a child runs now (started and not ended since).
    fn running(&self) -> bool {
        matches!(self.runs().last(), Some(Run::Started(_)))
    }

    /// `k5net status --json` from the child's socket, if it answers.
    fn status(&self) -> Option<String> {
        let args = vec![
            "--socket".to_string(),
            self.socket.display().to_string(),
            "status".into(),
            "--json".into(),
        ];
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = k5net_ctl::cli::run(&args, &mut out, &mut err);
        (code == 0).then(|| String::from_utf8(out).unwrap())
    }

    fn stop(&mut self) {
        self.state.stopping.store(true, Ordering::SeqCst);
        drop(self.state.stdin.lock().unwrap().take());
        if let Some(m) = self.manager.take() {
            m.join().unwrap();
        }
    }
}

impl Drop for Supervised {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The text of peer `id`'s object in a `status --json`, from its `"id"` to the next
/// peer's (its own fields come first, before anything nested).
fn json_peer<'a>(json: &'a str, id: &[u8; 16]) -> Option<&'a str> {
    let peers = &json[json.find("\"peers\":[")?..];
    let at = peers.find(&format!("{{\"id\":\"{}\"", hex::encode(id)))?;
    let rest = &peers[at + 1..];
    Some(&rest[..rest.find("{\"id\":\"").unwrap_or(rest.len())])
}

/// A child's session with `id`, by its status: `"normal"`, `"none"`, … or `None` if it
/// holds no such peer.
fn json_session<'a>(json: &'a str, id: &[u8; 16]) -> Option<&'a str> {
    let p = json_peer(json, id)?;
    let at = p.find("\"session\":\"")? + 11;
    Some(&p[at..at + p[at..].find('"')?])
}

/// A number field of a child's peer `id` (the first of that name in its object).
fn json_peer_num(json: &str, id: &[u8; 16], field: &str) -> Option<u64> {
    let p = json_peer(json, id)?;
    let at = p.find(&format!("\"{field}\":"))? + field.len() + 3;
    p[at..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The child's own `peer_id` by its status.
fn json_me(json: &str) -> Option<String> {
    let at = json.find("\"peer_id\":\"")? + 11;
    Some(json[at..at + 32].to_string())
}

/// Whether `m`'s data loop holds a normal session with `peer`.
fn normal_with(m: &Machine, peer: &[u8; 16]) -> bool {
    let live = m.daemon().live().expect("running");
    live.observer
        .peers()
        .into_iter()
        .any(|v| &v.id == peer && v.session == Some(k5p::session::Kind::Normal))
}

/// Whether `m`'s data loop holds any session with `peer`.
fn any_session_with(m: &Machine, peer: &[u8; 16]) -> bool {
    peers_of(m).1.contains(peer)
}

/// A UDP socket that takes whatever is sent to it and answers nothing: where a member's
/// direct path to the other member goes, so that everything between them goes through
/// the hub (relayed).
struct Sink(std::net::UdpSocket);

impl Sink {
    fn new() -> Sink {
        Sink(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
    }

    fn addr(&self) -> SocketAddr {
        self.0.local_addr().unwrap()
    }
}

/// The removal tests' machines as a network of ONE hub, hub A (the configuration's lines
/// for hub B left out; hub B's machine is never started): A, the member whose key may be
/// replaced, is the joiner's machine, a member of entry 0 as `guest` (role server); B is
/// the admin's machine, where the tools approve. Each member's direct path to the other
/// is a [`Sink`]: what A and B say to each other goes through the hub. Entry 0 made,
/// co-signed and started on hub A, the admin's machine and A, as `founded` does it for
/// two hubs.
fn one_hub_network() -> (Net, [Sink; 2]) {
    let mut net = machines();
    let rec = net.desk.join("joiner.record");
    let (c, out, err) = net
        .joiner
        .tool(&["network", "record", rec.to_str().unwrap()]);
    assert_eq!(c, 0, "{out}{err}");
    let conf = net.desk.join("network.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let signer_line = "member signer.record sig signer 198.18.0.23 2001:2:0:23::1\n";
    let hub_b_lines = [
        "hub hub-b.record 198.19.0.2:5000\n",
        "hub-address hub-b.record 198.18.0.202\n",
    ];
    for l in std::iter::once(signer_line).chain(hub_b_lines) {
        assert!(text.contains(l), "{l} in {text}");
    }
    let text = text.replace(
        signer_line,
        &format!("{signer_line}member joiner.record guest server 198.18.0.177 2001:2:0:4077::1\n"),
    );
    let text = hub_b_lines.iter().fold(text, |t, l| t.replace(l, ""));
    std::fs::write(&conf, text).unwrap();
    let (t1, t2) = (desk(&net, "t1"), desk(&net, "t2"));
    let approved = desk(&net, "lab.entry0.approved");
    let conf = conf.display().to_string();
    let (c, out, err) = net.admin.tool(&[
        "network", "create", &conf, "--token", &t1, "--token", &t2, "--out", &approved,
    ]);
    assert_eq!(c, 0, "{out}{err}");
    let network: [u8; 32] = hex::decode(after(&out, "network lab: id ")).unwrap();
    for m in net.all() {
        m.write_config(&network);
    }
    let entry0 = desk(&net, "lab.entry0");
    let (c, out, err) = net
        .signer
        .tool(&["network", "cosign", &approved, "--out", &entry0]);
    assert_eq!(c, 0, "{out}{err}");
    for m in [&net.hub_a, &net.admin, &net.joiner] {
        let (c, out, err) = m.tool(&["network", "start", &entry0]);
        assert_eq!(c, 0, "{}: {out}{err}", m.name);
    }
    let sinks = [Sink::new(), Sink::new()];
    let swap = |map: &mut Vec<(SocketAddr, SocketAddr)>, real: SocketAddr, to: SocketAddr| {
        let at = map
            .iter()
            .position(|(r, _)| *r == real)
            .expect("in the map");
        map[at].0 = to;
    };
    let (a_real, b_real) = (net.joiner.real, net.admin.real);
    swap(&mut net.joiner.map, b_real, sinks[0].addr());
    swap(&mut net.admin.map, a_real, sinks[1].addr());
    (net, sinks)
}

/// What a machine's disk holds after its replacement's switch: the key file names `new`
/// with no pair keys, the next device key is the device key (its seed `next_seed`, as
/// read before), and no next one is left. The key file's static key is the one the
/// roster `after` lists for `new`.
fn switched_on_disk(m: &Machine, new: &[u8; 16], next_seed: &[u8], after: &Machine) {
    let key = keyfile::load(&keyfile::path(&m.dir)).expect("the key file");
    assert_eq!(
        hex::encode(&key.peer_id),
        hex::encode(new),
        "{}: the key file names the new peer_id",
        m.name
    );
    assert!(
        key.pairs.is_empty(),
        "{}: no pair keys after the switch",
        m.name
    );
    let keys = m.dir.join("keys");
    assert_eq!(
        std::fs::read(keys.join("device-key")).unwrap(),
        next_seed,
        "{}: the next device key is the device key",
        m.name
    );
    assert!(
        !keys.join(k5net_daemon::node::run::NEXT_DEVICE_KEY).exists(),
        "{}: no next device key is left",
        m.name
    );
    assert_eq!(
        run_device_id(&m.dir),
        *new,
        "{}: the device key gives the new peer_id",
        m.name
    );
    let roster = roster_of(after);
    let st = roster.log().state();
    let s = st
        .members
        .iter()
        .find(|r| &r.peer_id == new)
        .map(|r| r.s)
        .or_else(|| st.hubs.iter().find(|r| &r.peer_id == new).map(|r| r.s))
        .unwrap_or_else(|| {
            panic!(
                "{}: the roster {} holds lists the new peer_id",
                m.name, after.name
            )
        });
    assert_eq!(
        hex::encode(&key.static_public(&P)),
        hex::encode(&s),
        "{}: the key file's static key is the one the new record names",
        m.name
    );
}

/// `k5net key --device --next` on `m`: its next device key's `peer_id` and seed file.
fn make_next_device_key(m: &Machine) -> ([u8; 16], Vec<u8>) {
    assert_eq!(
        run::main(&[
            "key".to_string(),
            "--device".into(),
            "--next".into(),
            "--config".into(),
            m.conf_str(),
        ]),
        0,
        "{}: k5net key --device --next",
        m.name
    );
    let keys = m.dir.join("keys");
    let public = tools::rekey::next_device_public(&P, &keys).expect("the next device key");
    (
        k5control::state::peer_id(&P, &public),
        std::fs::read(keys.join(k5net_daemon::node::run::NEXT_DEVICE_KEY)).unwrap(),
    )
}

/// The operator's restart of `d` after its next key was made, until its status names
/// that key (`device_key_next`: a daemon reads it only at its start).
fn restarted_with_next(d: &Supervised, next: &[u8; 16]) {
    d.restart();
    let want = format!("\"device_key_next\":\"{}\"", hex::encode(next));
    until(
        "the daemon restarted by the operator names its next device key in its status",
        30,
        || d.status().is_some_and(|s| s.contains(&want)),
        || format!("{}: {:?}", d.name, d.status()),
    );
}

/// `k5net rekey request` on `m`, then `k5net approve rekey` with both tokens on the
/// admin's machine, shown and then confirmed: the approved entry's file (its `.submit`
/// beside it).
fn rekey_approved(net: &Net, m: &Machine, new: &[u8; 16]) -> String {
    let request = desk(net, &format!("{}.rekey", m.name));
    let (c, out, err) = m.tool(&["rekey", "request", "--out", &request]);
    assert_eq!(c, 0, "{}: rekey request: {out}{err}", m.name);
    assert!(
        out.contains(&format!("becomes {}", &hex::encode(new)[..8])),
        "{}: rekey request: {out}",
        m.name
    );
    let (t1, t2) = (desk(net, "t1"), desk(net, "t2"));
    let base = ["approve", "rekey", &request, "--token", &t1, "--token", &t2];
    let (c, out, err) = net.admin.tool(&base);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("needs 2 token approvals"), "{out}");
    let entry = after(&out, "\nentry ").to_string();
    let approved = desk(net, &format!("{}-rekey.approved", m.name));
    let mut words = base.to_vec();
    words.extend(["--confirm", &entry, "--out", &approved]);
    let (c, out, err) = net.admin.tool(&words);
    assert_eq!(c, 0, "{out}{err}");
    approved
}

/// What one recovery took: from the publish (or the import) to the replaced daemon's
/// exit, from that exit to its start again, and from that start until every session
/// the test asks for is normal and carries data.
fn measured(case: &str, given: Instant, d: &Supervised, stages: &[(&str, Instant)]) {
    let exit = d.exits().first().map(|e| e.0).expect("an exit");
    let start = d.last_start().expect("a start");
    let normal = stages.last().expect("a stage").1;
    let each: Vec<String> = stages
        .iter()
        .map(|(what, at)| format!("{what} {:.1} s", at.duration_since(start).as_secs_f64()))
        .collect();
    eprintln!(
        "MEASURED {case}: exit {:.1} s after the entry was given; started again {:.1} s after \
         the exit; every session normal with data {:.1} s after that start ({:.1} s in all); \
         after the start: {}",
        exit.duration_since(given).as_secs_f64(),
        start.duration_since(exit).as_secs_f64(),
        normal.duration_since(start).as_secs_f64(),
        normal.duration_since(given).as_secs_f64(),
        each.join(", ")
    );
}

// The bounds below are set from what the three tests measured (the `MEASURED` lines
// they print), with margin: eight runs of this whole target on each system, its
// fourteen tests in parallel as the gate runs them, and before those twenty runs of
// each of the three alone (the two hub tests as they were before the hub's start was
// held):
//
// - the replaced daemon's exit: 0.0 to 0.2 s after the publish or the import (Linux and
//   macOS alike);
// - its start again: 2.0 s after the exit ([`RESTART_AFTER`]); it answers on its socket
//   as its new peer_id within 0.2 s of that start;
// - every session normal with data, after that start, with the tests in parallel: a
//   member's replacement 1.7 s on Linux in 7 of 8 runs and 13.8 s in the other, 1.2 to
//   1.7 s on macOS in 7 of 8 and 14.1 s in the other; the hub's given to a member 1.4
//   to 4.7 s on Linux in 7 of 8 and 14.6 s in the other, 1.4 s on macOS in 5 of 8 and
//   14.0 to 14.5 s in the other three; the hub's 1.4 to 1.6 s on Linux, and on macOS
//   1.4 to 1.5 s in 4 of 8 and 14.2 to 14.3 s in the other four. Alone, the runs fell
//   in the same steps and took 14.5 s at most. The step at about 14 s fits K5P §8.5's
//   end of a restricted session that is the only one, 15 s after a packet nothing
//   answered (draft 103); no trace of such a run was read here. Before that rule these
//   tests measured up to 43.5 s.

/// How long after the entry is given the replaced daemon must have ended its process
/// (measured: at most 0.2 s).
const EXIT_WITHIN: u64 = 30;

/// How long the members of the hub's tests may take to save its replacement after its
/// exit, with its start again held (measured under load: see the branch's report).
const SAVED_WITHIN: u64 = 60;

/// How long after its end the replaced daemon must answer again as its new `peer_id`
/// ([`RESTART_AFTER`] and its start).
const UP_WITHIN: u64 = 30;

/// How long after that start every session the test asks for must be normal again and
/// carry data (measured: at most 14.6 s on either system with this target's tests in
/// parallel; a builder's runs on a loaded Linux host, before K5P draft 103 was built,
/// had a member's replacement normal at 15 to 16 s). 45 s is three times the worst
/// measured here.
const NORMAL_WITHIN: u64 = 45;

/// The last lines of each run's log of the child daemon on `m`'s disk.
fn child_log(m: &Machine) -> String {
    let mut text = String::new();
    for n in 0.. {
        let Ok(log) = std::fs::read_to_string(m.dir.join(format!("daemon-{n}.log"))) else {
            break;
        };
        let lines: Vec<&str> = log.lines().collect();
        text.push_str(&format!("--- run {n}\n"));
        for l in &lines[lines.len().saturating_sub(40)..] {
            text.push_str(l);
            text.push('\n');
        }
    }
    text
}

/// The last counters each run of the child on `m`'s disk wrote (`control-<pid>.log`), by
/// file name.
fn child_control(m: &Machine) -> Vec<(String, String)> {
    let mut runs = Vec::new();
    for e in std::fs::read_dir(&m.dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if name.starts_with("control-") && name.ends_with(".log") {
            let text = std::fs::read_to_string(&p).unwrap();
            runs.push((name, text.lines().last().unwrap_or("").to_string()));
        }
    }
    runs.sort();
    runs
}

/// Whether the child holds a normal session with `peer`, by its status.
fn child_normal(d: &Supervised, peer: &[u8; 16]) -> bool {
    d.status()
        .is_some_and(|s| json_session(&s, peer) == Some("normal"))
}

/// Hands `from` UDP packets to the child `to` (at `to_address`), for up to `secs`
/// seconds, and says whether the child's data loop received one from `from` (its
/// `rx_packets` for `from` moved: IP packets that authenticated and passed its checks).
fn udp_reaches_child(from: &Machine, to: &Supervised, to_address: &str, secs: u64) -> bool {
    let rx = || {
        to.status()
            .and_then(|s| json_peer_num(&s, &from.id, "rx_packets"))
    };
    let before = rx().unwrap_or(0);
    let pkt = udp4(v4_of(from.address), v4_of(to_address), 5353);
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        for _ in 0..5 {
            from.inject(&pkt);
            std::thread::sleep(Duration::from_millis(100));
        }
        if rx().is_some_and(|n| n > before) {
            return true;
        }
    }
    false
}

/// Every in-process machine of `ms` holds neither a peer nor a session with `old`.
fn none_holds(ms: &[&Machine], old: &[u8; 16], what: &str) {
    for m in ms {
        let (peers, sessions) = peers_of(m);
        assert!(
            !sessions.contains(old),
            "{}: a session with {what}'s old peer_id",
            m.name
        );
        assert!(
            !peers.contains(old),
            "{}: {what}'s old peer_id is still a peer",
            m.name
        );
    }
}

/// The replaced daemon's ends so far: one, with the restart status.
fn ended_once_with_restart(d: &Supervised) {
    let codes: Vec<Option<i32>> = d.exits().iter().map(|e| e.1).collect();
    assert_eq!(
        codes,
        vec![Some(run::RESTART_STATUS)],
        "{}: its daemon ends its process once, with the restart status (every start and \
         end: {:?})",
        d.name,
        d.runs()
    );
}

const MEMBER_TEST: &str =
    "a_members_device_key_replacement_restarts_its_daemon_as_its_new_peer_id_through_real_daemons";

/// Control §3.4, change `0x04`, through whole daemons and the real tools, A's own
/// replacement. A (the joiner's machine, a member) runs as a process of its own under a
/// stand-in service manager ([`Supervised`]); the hub, the signer and B (the admin's
/// machine) in this process, on the network of ONE hub ([`one_hub_network`]), where all
/// that passes between A and B goes through the hub.
///
/// 1. A holds normal sessions with the hub and with B, and B's packets reach it.
/// 2. `k5net key --device --next` makes A's next device key while its daemon runs; the
///    operator restarts the daemon, whose status then names that key.
/// 3. `k5net rekey request` on A, `k5net approve rekey` with both tokens on B, and
///    `k5net publish`: the entry is co-signed and reaches A by the network alone
///    (control §2.4, draft 140: the hub sends it to A before it erases A's old
///    `peer_id`); nothing is imported.
/// 4. A's daemon ends its process once, with the restart status, and its disk holds
///    the switch: the key file names the new `peer_id` with no pair keys, the next
///    device key is the device key, none is left, and the key file's static key is the
///    one the new record names.
/// 5. Started again from its own disk, A is its new `peer_id`; within [`NORMAL_WITHIN`]
///    it holds normal sessions with the hub and B, each holds one with it, and B's
///    packets reach it. No machine holds A's old `peer_id` as a peer or a session, and
///    every machine saved the entry.
#[test]
fn a_members_device_key_replacement_restarts_its_daemon_as_its_new_peer_id_through_real_daemons() {
    daemon_child_if_asked();
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _log = Captured::on();
    let (mut net, _sinks) = one_hub_network();
    for m in [&mut net.hub_a, &mut net.signer, &mut net.admin] {
        m.start();
    }
    let mut a = Supervised::start(&net.joiner, MEMBER_TEST);
    let (hub, b, old) = (net.hub_a.id, net.admin.id, net.joiner.id);
    let a_address = net.joiner.address;
    let seen = |net: &Net, a: &Supervised| {
        format!(
            "{}A: {:?}\nA's log:\n{}",
            net.where_all(),
            a.status(),
            child_log(&net.joiner)
        )
    };

    // ---- 1. Up: A's sessions with the hub and B, and B's packets reach it.
    until(
        "every machine runs, the signer caught up, and A and the hub hold a normal session",
        90,
        || {
            [&net.hub_a, &net.signer, &net.admin]
                .iter()
                .all(|m| m.ready())
                && net.signer.status().contains("caught up: true")
                && normal_with(&net.hub_a, &old)
                && child_normal(&a, &hub)
        },
        || seen(&net, &a),
    );
    assert!(
        udp_reaches_child(&net.admin, &a, a_address, 60),
        "no packet from B reached A through the hub\n{}",
        seen(&net, &a)
    );
    until(
        "A and B hold a normal session with each other",
        30,
        || normal_with(&net.admin, &old) && child_normal(&a, &b),
        || seen(&net, &a),
    );

    // ---- 2. The next device key, made while the daemon runs, and the operator's restart.
    let (new, next_seed) = make_next_device_key(&net.joiner);
    assert_ne!(new, old);
    restarted_with_next(&a, &new);
    until(
        "A, restarted by the operator, holds normal sessions with the hub",
        60,
        || child_normal(&a, &hub) && normal_with(&net.hub_a, &old),
        || seen(&net, &a),
    );

    // ---- 3. The request, the approvals, and the publish.
    let approved = rekey_approved(&net, &net.joiner, &new);
    assert!(
        a.exits().is_empty(),
        "A's daemon ended before its replacement: {:?}",
        a.runs()
    );
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{approved}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    let given = Instant::now();

    // ---- 4. A's daemon ends its process, with the restart status, switched on its disk.
    until(
        "A's daemon ends its process",
        EXIT_WITHIN,
        || !a.exits().is_empty(),
        || seen(&net, &a),
    );
    ended_once_with_restart(&a);
    switched_on_disk(&net.joiner, &new, &next_seed, &net.hub_a);

    // ---- 5. Started again as its new peer_id.
    let new_hex = hex::encode(&new);
    until(
        "A's daemon is started again as its new peer_id",
        UP_WITHIN,
        || a.status().and_then(|s| json_me(&s)).as_deref() == Some(new_hex.as_str()),
        || format!("{:?}\n{}", a.runs(), seen(&net, &a)),
    );
    let up = Instant::now();
    // A session between two members is made when one of them has something to send
    // (K5P §5): B's packets first, then the sessions.
    assert!(
        udp_reaches_child(&net.admin, &a, a_address, NORMAL_WITHIN),
        "no packet from B reached A under its new peer_id\n{}",
        seen(&net, &a)
    );
    let data = Instant::now();
    until(
        "A under its new peer_id: normal sessions with the hub and B, each way",
        30,
        || {
            normal_with(&net.hub_a, &new)
                && normal_with(&net.admin, &new)
                && child_normal(&a, &hub)
                && child_normal(&a, &b)
        },
        || {
            format!(
                "normal: the hub with new A {}, B with new A {}, A with the hub {}, A with B \
                 {}\n{}",
                normal_with(&net.hub_a, &new),
                normal_with(&net.admin, &new),
                child_normal(&a, &hub),
                child_normal(&a, &b),
                seen(&net, &a)
            )
        },
    );
    let normal = Instant::now();
    none_holds(&[&net.hub_a, &net.signer, &net.admin], &old, "A");
    let status = a.status().expect("A's status");
    assert!(
        json_peer(&status, &old).is_none(),
        "A lists its own old peer_id as a peer: {status}"
    );
    for m in [&net.hub_a, &net.signer, &net.admin, &net.joiner] {
        assert_eq!(
            m.saved_epoch(),
            Some(1),
            "{}: the replacement saved",
            m.name
        );
    }
    ended_once_with_restart(&a);
    assert!(a.running(), "A's daemon runs: {:?}", a.runs());
    measured(
        "a member's replacement",
        given,
        &a,
        &[
            ("A answers as its new peer_id", up),
            ("B's packets reach A", data),
            ("the sessions normal", normal),
        ],
    );
    a.stop();
    net.end();
}

const HUB_TEST: &str =
    "a_sole_hubs_device_key_replacement_restarts_it_as_its_new_peer_id_through_real_daemons";
const HUB_VIA_MEMBER_TEST: &str = "a_sole_hubs_device_key_replacement_given_to_a_member_reaches_it_and_its_members_through_real_daemons";

/// Control §3.4, change `0x04`, through whole daemons and the real tools, for the
/// network's ONLY hub (control §2.4, draft 140: "the machine an entry removes is sent it
/// first", and a machine replaced sends its own replacement to its peers before it
/// erases). The hub runs as a process of its own under a stand-in service manager
/// ([`Supervised`]); the signer, A (the joiner's machine) and B (the admin's machine) in
/// this process. A and B have no direct path: what passes between them is relayed by
/// the hub.
///
/// 1. A and B hold normal sessions with the hub, the signer one, and A's and B's
///    packets reach each other.
/// 2. The hub's next device key, made while its daemon runs, and the operator's restart.
/// 3. `k5net rekey request` on the hub, `k5net approve rekey` on B with both tokens, and
///    `k5net publish` on B: the signer co-signs it and sends it to the hub first.
/// 4. The hub's daemon ends its process once, with the restart status; its start again
///    is held while A, B and the signer save the entry, which only the hub's last run
///    can then have given them (none admits its new `peer_id` before it has the entry,
///    and none holds a session with another that has it); the hub's disk holds the
///    switch. Then the start goes ahead.
/// 5. Started again from its own disk and its own configuration (the same listen
///    address: the members know it at its roster address alone), the hub is its new
///    `peer_id`. Within [`NORMAL_WITHIN`] A and B hold normal sessions with it and it
///    with them, the signer one, the session between A and B is normal at both ends, and
///    packets cross it both ways through the hub. No machine holds the hub's old
///    `peer_id` as a peer or a session.
#[test]
fn a_sole_hubs_device_key_replacement_restarts_it_as_its_new_peer_id_through_real_daemons() {
    daemon_child_if_asked();
    hub_replacement_through_real_daemons(HUB_TEST, false);
}

/// The same, with the hub's replacement entry given to member A first, by `k5net
/// import` (co-signed with the signer's key from its disk, as `k5net publish` would
/// have had it co-signed): A sends it on to the hub before it erases the hub's old
/// `peer_id` (control §2.4, draft 140), and the hub then tells the others before it
/// erases (the signer, which holds no session with A, has it only from the hub).
#[test]
fn a_sole_hubs_device_key_replacement_given_to_a_member_reaches_it_and_its_members_through_real_daemons()
 {
    daemon_child_if_asked();
    hub_replacement_through_real_daemons(HUB_VIA_MEMBER_TEST, true);
}

/// The two tests above: `via_member` is the second.
fn hub_replacement_through_real_daemons(test: &'static str, via_member: bool) {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _log = Captured::on();
    let (mut net, _sinks) = one_hub_network();
    let mut h = Supervised::start(&net.hub_a, test);
    for m in [&mut net.signer, &mut net.admin, &mut net.joiner] {
        m.start();
    }
    let (old, a, b, s) = (net.hub_a.id, net.joiner.id, net.admin.id, net.signer.id);
    let seen = |net: &Net, h: &Supervised| {
        format!(
            "{}hub: {:?}\nthe hub's log:\n{}",
            net.where_all(),
            h.status(),
            child_log(&net.hub_a)
        )
    };
    // A's and B's sessions with the hub are normal ones (control §6.3 rule 6); the
    // signer's is asked to be there, whatever its kind.
    let members_normal_with = |net: &Net, h: &Supervised, hub: &[u8; 16]| {
        normal_with(&net.admin, hub)
            && normal_with(&net.joiner, hub)
            && any_session_with(&net.signer, hub)
            && h.status().is_some_and(|st| {
                json_session(&st, &a) == Some("normal")
                    && json_session(&st, &b) == Some("normal")
                    && json_session(&st, &s).is_some_and(|k| k != "none")
            })
    };

    // ---- 1. Up, and A's and B's packets cross through the hub.
    until(
        "every machine runs, the signer caught up, and every member and the hub hold a \
         normal session",
        90,
        || {
            [&net.signer, &net.admin, &net.joiner]
                .iter()
                .all(|m| m.ready())
                && net.signer.status().contains("caught up: true")
                && members_normal_with(&net, &h, &old)
        },
        || seen(&net, &h),
    );
    for (from, to) in [(&net.admin, &net.joiner), (&net.joiner, &net.admin)] {
        assert!(
            udp_reaches(from, to, 5353, 60),
            "no packet from {} reached {} through the hub\n{}",
            from.name,
            to.name,
            seen(&net, &h)
        );
    }
    until(
        "A and B hold a normal session with each other",
        30,
        || normal_with(&net.admin, &a) && normal_with(&net.joiner, &b),
        || seen(&net, &h),
    );

    // ---- 2. The hub's next device key, and the operator's restart.
    let (new, next_seed) = make_next_device_key(&net.hub_a);
    assert_ne!(new, old);
    restarted_with_next(&h, &new);
    until(
        "the hub, restarted by the operator, and every member hold normal sessions",
        90,
        || members_normal_with(&net, &h, &old),
        || seen(&net, &h),
    );

    // ---- 3. The request, the approvals, and the entry given.
    let approved = rekey_approved(&net, &net.hub_a, &new);
    assert!(
        h.exits().is_empty(),
        "the hub's daemon ended before its replacement: {:?}",
        h.runs()
    );
    h.hold_restart();
    let hub_dir = net.hub_a.dir.clone();
    let mark = |what: &str| {
        diag_append(
            &hub_dir.join("diag-marks.log"),
            &format!("{} MARK {what}", wall_ms()),
        )
    };
    let diag_stop = Arc::new(AtomicBool::new(false));
    let diag_threads: Vec<JoinHandle<()>> =
        [("A", &net.joiner), ("B", &net.admin), ("S", &net.signer)]
            .iter()
            .map(|(who, m)| {
                diag_watch(
                    Arc::clone(&m.up.as_ref().unwrap().daemon),
                    hub_dir.join(format!("diag-{who}.log")),
                    (*who).to_string(),
                    Arc::clone(&diag_stop),
                )
            })
            .collect();
    let given_wall = wall_ms();
    mark("the entry is given");
    let given = if via_member {
        let signer_key = {
            let key = k5net_daemon::node::run::read_signing_key(
                &net.signer.dir.join("keys"),
                k5net_daemon::node::KeyKind::Signer,
            )
            .unwrap();
            let seed: [u8; 32] = key.bytes().try_into().unwrap();
            HybridSecret::from_seed(&P, &seed).unwrap()
        };
        let mut e = SignedEntry::decode(&std::fs::read(&approved).unwrap()).unwrap();
        e.cosign = Some(
            signer_key
                .sign(
                    b"k5r cosign",
                    &e.cosign_object(),
                    Rnd::fresh(&mut tools::Os),
                )
                .unwrap(),
        );
        let file = net.joiner.dir.join("hub-rekey.entry");
        std::fs::write(
            &file,
            k5control::file::write(&[k5control::file::Message {
                ctype: 0x12,
                body: e.encode(),
            }])
            .unwrap(),
        )
        .unwrap();
        assert!(
            !any_session_with(&net.signer, &a),
            "the signer holds a session with A: what it saves need not come from the hub"
        );
        let (c, out, err) = net.joiner.ctl(&["import", file.to_str().unwrap()]);
        assert_eq!(c, 0, "{out}{err}");
        assert!(out.contains("1: applied"), "A's import: {out}");
        Instant::now()
    } else {
        for (who, m) in [("A", &net.joiner), ("B", &net.admin)] {
            assert!(
                !any_session_with(&net.signer, &m.id),
                "the signer holds a session with {who}: what {who} saves need not come \
                 from the hub"
            );
        }
        let (c, out, err) = net
            .admin
            .ctl(&["publish", "23", &format!("{approved}.submit")]);
        assert_eq!(c, 0, "{out}{err}");
        Instant::now()
    };

    // ---- 4. The hub's daemon ends its process; its members were told first.
    until(
        "the hub's daemon ends its process",
        EXIT_WITHIN,
        || !h.exits().is_empty(),
        || seen(&net, &h),
    );
    let exit_seen = Instant::now();
    mark("the hub's exit seen by the test");
    ended_once_with_restart(&h);
    assert_eq!(
        net.hub_a.saved_epoch(),
        Some(1),
        "the hub saved its replacement before it ended"
    );
    // The hub's start again is held: until it is let go, the hub's last run is the only
    // machine that can have given A and B the entry (they reach each other only through
    // the hub, and the signer sends a hub's replacement to the hub alone). So their
    // saving it in this wait is the rule's ("sent first", control §2.4), however long
    // the wait: SAVED_WITHIN bounds how slow a loaded host may be, not the rule.
    until(
        "A, B and the signer saved the hub's replacement, with the hub down",
        SAVED_WITHIN,
        || {
            [&net.signer, &net.admin, &net.joiner]
                .iter()
                .all(|m| m.saved_epoch() == Some(1))
        },
        || {
            format!(
                "saved: the signer {:?}, B {:?}, A {:?}\nthe hub's runs' last counters: \
                 {:?}\n{}",
                net.signer.saved_epoch(),
                net.admin.saved_epoch(),
                net.joiner.saved_epoch(),
                child_control(&net.hub_a),
                seen(&net, &h)
            )
        },
    );
    let saved = Instant::now();
    assert!(
        // The first run, ended by the operator; the second, ended by the replacement.
        !h.running() && h.runs().len() == 4,
        "the hub's start again was held while they saved it: {:?}",
        h.runs()
    );
    h.release_restart();
    eprintln!(
        "MEASURED the members saved the hub's replacement {:.1} s after its exit was seen; \
         the hub's runs' last counters: {:?}",
        saved.duration_since(exit_seen).as_secs_f64(),
        child_control(&net.hub_a)
            .iter()
            .map(|(_, l)| l
                .split(" sends ")
                .nth(1)
                .map_or("", |x| &x[..x.len().min(40)]))
            .collect::<Vec<_>>()
    );
    switched_on_disk(&net.hub_a, &new, &next_seed, &net.signer);

    // ---- 5. Started again as its new peer_id, on its port.
    let new_hex = hex::encode(&new);
    until(
        "the hub's daemon is started again as its new peer_id",
        UP_WITHIN,
        || h.status().and_then(|s| json_me(&s)).as_deref() == Some(new_hex.as_str()),
        || format!("{:?}\n{}", h.runs(), seen(&net, &h)),
    );
    let up = Instant::now();
    mark("the hub answers as its new peer_id");
    until(
        "the hub under its new peer_id: normal sessions with A and B, each way, and one \
         with the signer",
        NORMAL_WITHIN,
        || members_normal_with(&net, &h, &new),
        || seen(&net, &h),
    );
    let with_hub = Instant::now();
    mark("every member and the hub hold a session");
    // Between A and B: packets each way through the hub (a session between two members
    // is made when one has something to send, K5P §5), then the session at both ends.
    for (from, to) in [(&net.admin, &net.joiner), (&net.joiner, &net.admin)] {
        assert!(
            udp_reaches(from, to, 5353, NORMAL_WITHIN),
            "no packet from {} reached {} through the hub under its new peer_id\n{}",
            from.name,
            to.name,
            seen(&net, &h)
        );
    }
    let data = Instant::now();
    until(
        "the relayed session between A and B is normal at both ends",
        30,
        || normal_with(&net.admin, &a) && normal_with(&net.joiner, &b),
        || seen(&net, &h),
    );
    let normal = Instant::now();
    none_holds(&[&net.signer, &net.admin, &net.joiner], &old, "the hub");
    ended_once_with_restart(&h);
    assert!(h.running(), "the hub's daemon runs: {:?}", h.runs());
    mark("A and B normal");
    let normal_wall = wall_ms();
    diag_stop.store(true, Ordering::SeqCst);
    for t in diag_threads {
        t.join().unwrap();
    }
    let ports = |m: &Machine| format!("{:?}", ports_of(m));
    let logs = k5net_daemon::log::take();
    diag_print(
        &hub_dir,
        given_wall - 2_000,
        normal_wall + 1_000,
        &format!(
            "old hub {} new hub {} A {} B {} S {}; hub at {}; ports A {} B {} S {}",
            hex::encode(&old[..4]),
            hex::encode(&new[..4]),
            hex::encode(&a[..4]),
            hex::encode(&b[..4]),
            hex::encode(&s[..4]),
            net.hub_a.real,
            ports(&net.joiner),
            ports(&net.admin),
            ports(&net.signer)
        ),
        &logs,
    );
    measured(
        if via_member {
            "the sole hub's replacement given to a member"
        } else {
            "the sole hub's replacement"
        },
        given,
        &h,
        &[
            ("the hub answers as its new peer_id", up),
            ("the hub's sessions normal", with_hub),
            ("A's and B's packets cross", data),
            ("A and B normal", normal),
        ],
    );
    h.stop();
    net.end();
}

/// The app socket's status document of `m`'s daemon (`appsock`), asked once through a
/// socket served for the call, in `m`'s own directory.
fn app_status(m: &Machine) -> String {
    use k5net_ctl::local::{self, Command, Kind, Request, Response};
    let socket = m.dir.join("app").join("k5net.sock");
    let listener = k5net_daemon::appsock::bind_user_socket(&socket).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let daemon = Arc::clone(&m.up.as_ref().expect("running").daemon);
    let access = k5net_daemon::appsock::UserAccess {
        console_uid: || Some(k5net_io::process::euid()),
        peer_uid: |s| k5net_io::process::peer_uid(s),
    };
    let (st, p) = (Arc::clone(&stop), socket.clone());
    let served = std::thread::spawn(move || {
        k5net_daemon::appsock::serve_user(daemon, listener, &p, access, &st)
    });
    let body = Request {
        command: Command::Status,
        json: true,
        all: false,
        param: 0,
        arg: String::new(),
    }
    .encode();
    let mut s = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    local::write_frame(&mut s, &body).unwrap();
    let r = Response::decode(
        &local::read_frame(&mut s, local::MAX_RESPONSE)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    drop(s);
    stop.store(true, Ordering::Relaxed);
    served.join().unwrap().unwrap();
    assert_eq!(r.kind, Kind::Done, "{}", r.text);
    r.text
}

/// K5P §8.6 (draft 104) on a machine with a control plane: the wrong-tag alarm's words
/// join the node's alarms (`node.alarms` in `status --json`, and the `alarm:` lines
/// under `control plane:`), beside the `pair_key_alarms` entry, and the app socket's
/// `alarms` count holds it.
///
/// The admin's key file is given another KEM key than its roster record names before
/// its first start: it holds its X25519 key and not the `ekS` the hubs know it by. Its
/// handshakes with hub A authenticate `S` (§2) and come up restricted; the pair-key
/// exchange's `tag_O` then does not verify at the refresher R of the two, the one with the
/// smaller `peer_id` (§8.2), which raises the alarm naming the other, O.
#[test]
fn a_wrong_pair_key_tag_shows_among_a_node_machines_alarms() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut net, soft) = machines_with_approvers();
    founded_by_approvers(&net, &soft);
    let mut key = keyfile::load_or_create_as(&net.admin.dir, net.admin.id).unwrap();
    assert!(key.pairs.is_empty(), "no pair key before the first start");
    key.kem_seed = k5p_crypto::Zeroizing::new([0x5e; 64]);
    keyfile::save(&net.admin.dir, &key).unwrap();
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.admin,
    ] {
        m.start();
    }
    let (r, o) = if net.admin.id < net.hub_a.id {
        (&net.admin, &net.hub_a)
    } else {
        (&net.hub_a, &net.admin)
    };
    let o_hex = hex::encode(&o.id);
    let entry = format!(r#"{{"peer":"{o_hex}","count":"#);
    let words = format!("a wrong pair-key tag with peer {o_hex}: ");
    until(
        &format!(
            "{}'s status shows the wrong-tag alarm naming {}",
            r.name, o.name
        ),
        90,
        || {
            let (c, out, _) = r.ctl(&["status", "--json"]);
            c == 0 && out.contains(&entry)
        },
        || net.where_all(),
    );

    // JSON: the entry, and its words among the node's alarms.
    let (c, json, err) = r.ctl(&["status", "--json"]);
    assert_eq!(c, 0, "{json}{err}");
    assert!(json.contains(&entry), "{json}");
    let node = &json[json
        .find(r#""node":{"#)
        .unwrap_or_else(|| panic!("no node: {json}"))..];
    let node_alarms = &node[node
        .find(r#""alarms":["#)
        .unwrap_or_else(|| panic!("no node alarms: {json}"))..];
    assert!(
        node_alarms.contains(&format!("\"{words}")),
        "the words in node.alarms: {json}"
    );

    // Text: one `alarm:` line with the words, under `control plane:`.
    let (c, text, err) = r.ctl(&["status"]);
    assert_eq!(c, 0, "{text}{err}");
    let at = text
        .find("\ncontrol plane: ")
        .unwrap_or_else(|| panic!("no control plane part: {text}"));
    let said = |t: &str| {
        t.lines()
            .filter(|l| l.trim_start().starts_with(&format!("alarm: {words}")))
            .count()
    };
    assert_eq!(said(&text[at..]), 1, "{text}");
    assert_eq!(said(&text[..at]), 0, "said once, among the node's: {text}");

    // The app socket: its count is the node's own alarms and the wrong-tag ones. Read
    // until the two counts beside it stand still across the read (another wrong tag, or
    // one with hub B, may come in between).
    until(
        "the app socket's alarms count read between two equal reads",
        30,
        || {
            let shown = |m: &Machine| {
                let (_, j, _) = m.ctl(&["status", "--json"]);
                let pk = &j[j.find(r#""pair_key_alarms":["#).expect("pair_key_alarms")..];
                let pk = &pk[..pk.find(']').expect("its end")];
                (m.alarms().len(), pk.matches(r#"{"peer":"#).count())
            };
            let before = shown(r);
            let doc = app_status(r);
            let after = shown(r);
            if before != after {
                return false;
            }
            let network = &doc[doc.find(r#""network":{"#).expect("network")..];
            let n = number_after(network, r#""alarms":"#)
                .unwrap_or_else(|| panic!("no alarms count: {doc}"));
            assert!(before.1 >= 1, "{before:?}");
            assert_eq!(
                n,
                (before.0 + before.1) as u64,
                "the app's count, the node's alarms {} and the wrong-tag ones {}: {doc}",
                before.0,
                before.1
            );
            true
        },
        || net.where_all(),
    );
    net.end();
}

// ---- Diagnosis only (branch rotation-behind): a member that was down through the
// sole hub's own replacement, started afterwards.

/// The lines of each run of the hub child that say what its data loop held unsent at a
/// `Forget` and at its exit, and its replacement, each prefixed `SWITCH <run's log>`.
fn switch_lines(hub: &Machine) -> String {
    let mut names: Vec<String> = std::fs::read_dir(&hub.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("daemon-") && n.ends_with(".log"))
        .collect();
    names.sort();
    let mut text = String::new();
    for name in names {
        let log = std::fs::read_to_string(hub.dir.join(&name)).unwrap_or_default();
        for l in log.lines().filter(|l| {
            [
                "event=forget-control-wait",
                "event=control-frame-waited",
                "event=exit-control-report",
                "event=device-key-replaced",
                "event=pair-keys-saved",
            ]
            .iter()
            .any(|e| l.contains(e))
        }) {
            let l = l.split_once("... ").map_or(l, |x| x.1);
            text.push_str(&format!("SWITCH {name} {l}\n"));
        }
    }
    text
}

const BEHIND_TEST: &str =
    "a_member_down_through_the_sole_hubs_replacement_catches_up_through_real_daemons";

/// The highest `pk_alarms` and `pair_key_ignored` any `STATE` line of `who` in the
/// diagnosis files of `dir` shows.
fn diag_pk_counts(dir: &Path, prefix: &str) -> (u64, u64) {
    let mut most = (0, 0);
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if !(name.starts_with(prefix) && name.ends_with(".log")) {
            continue;
        }
        for l in std::fs::read_to_string(&p).unwrap().lines() {
            let n = |key: &str| {
                l.split(key)
                    .nth(1)
                    .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|d| d.parse::<u64>().ok())
            };
            if let Some(a) = n("pk_alarms ") {
                most.0 = most.0.max(a);
            }
            if let Some(i) = n("pair_key_ignored: ") {
                most.1 = most.1.max(i);
            }
        }
    }
    most
}

/// A member A is down while the network's only hub replaces its own device key, and is
/// started afterwards: its disk names the hub's old `peer_id` (same address, same static
/// key), the hub runs as its new one. What A's handshakes meet, the pair-key roles each
/// end takes, any wrong tag (K5P §8.6), when A applies the hub's `0x04`, and when A's
/// session with the new `peer_id` is normal with data both ways through the hub to B.
#[test]
fn a_member_down_through_the_sole_hubs_replacement_catches_up_through_real_daemons() {
    daemon_child_if_asked();
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _log = Captured::on();
    let (mut net, _sinks) = one_hub_network();
    let mut h = Supervised::start(&net.hub_a, BEHIND_TEST);
    for m in [&mut net.signer, &mut net.admin, &mut net.joiner] {
        m.start();
    }
    let (old, a, b) = (net.hub_a.id, net.joiner.id, net.admin.id);
    let seen = |net: &Net, h: &Supervised| {
        format!(
            "{}hub: {:?}\nthe hub's switch:\n{}\nthe hub's log:\n{}",
            net.where_all(),
            h.status(),
            switch_lines(&net.hub_a),
            child_log(&net.hub_a)
        )
    };
    let hub_normal_with = |h: &Supervised, peers: &[[u8; 16]]| {
        h.status()
            .is_some_and(|st| peers.iter().all(|p| json_session(&st, p) == Some("normal")))
    };
    until(
        "every machine runs, the signer caught up, A and B and the hub hold normal sessions",
        90,
        || {
            [&net.signer, &net.admin, &net.joiner]
                .iter()
                .all(|m| m.ready())
                && net.signer.status().contains("caught up: true")
                && normal_with(&net.admin, &old)
                && normal_with(&net.joiner, &old)
                && hub_normal_with(&h, &[a, b])
        },
        || seen(&net, &h),
    );
    for (from, to) in [(&net.admin, &net.joiner), (&net.joiner, &net.admin)] {
        assert!(
            udp_reaches(from, to, 5353, 60),
            "before: no packet from {} reached {}\n{}",
            from.name,
            to.name,
            seen(&net, &h)
        );
    }
    let (new, _next_seed) = make_next_device_key(&net.hub_a);
    restarted_with_next(&h, &new);
    until(
        "the hub, restarted by the operator, and A and B hold normal sessions",
        90,
        || {
            normal_with(&net.admin, &old)
                && normal_with(&net.joiner, &old)
                && hub_normal_with(&h, &[a, b])
        },
        || seen(&net, &h),
    );
    let a_pairs_before = keyfile::load(&keyfile::path(&net.joiner.dir))
        .expect("A's key file")
        .pairs
        .len();
    let approved = rekey_approved(&net, &net.hub_a, &new);

    // ---- A down; the hub's replacement; the hub started again as its new peer_id.
    net.joiner.stop();
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{approved}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "the hub's daemon ends its process",
        EXIT_WITHIN,
        || !h.exits().is_empty(),
        || seen(&net, &h),
    );
    ended_once_with_restart(&h);
    let new_hex = hex::encode(&new);
    until(
        "the hub's daemon is started again as its new peer_id",
        UP_WITHIN,
        || h.status().and_then(|s| json_me(&s)).as_deref() == Some(new_hex.as_str()),
        || format!("{:?}\n{}", h.runs(), seen(&net, &h)),
    );
    until(
        "B and the hub's new peer_id hold normal sessions",
        NORMAL_WITHIN,
        || normal_with(&net.admin, &new) && hub_normal_with(&h, &[b]),
        || seen(&net, &h),
    );
    assert_eq!(
        net.joiner.saved_epoch(),
        Some(0),
        "A, down through the replacement, still holds entry 0"
    );

    // ---- A started again from its disk, which names the hub's old peer_id.
    let hub_dir = net.hub_a.dir.clone();
    let mark = |what: &str| {
        diag_append(
            &hub_dir.join("diag-marks.log"),
            &format!("{} MARK {what}", wall_ms()),
        )
    };
    let diag_stop = Arc::new(AtomicBool::new(false));
    let mut diag_threads: Vec<JoinHandle<()>> = [("B", &net.admin), ("S", &net.signer)]
        .iter()
        .map(|(who, m)| {
            diag_watch(
                Arc::clone(&m.up.as_ref().unwrap().daemon),
                hub_dir.join(format!("diag-{who}.log")),
                (*who).to_string(),
                Arc::clone(&diag_stop),
            )
        })
        .collect();
    let start_wall = wall_ms();
    mark("A started");
    net.joiner.start();
    let a_start = Instant::now();
    diag_threads.push(diag_watch(
        Arc::clone(&net.joiner.up.as_ref().unwrap().daemon),
        hub_dir.join("diag-A.log"),
        "A".to_string(),
        Arc::clone(&diag_stop),
    ));
    until(
        "A applies the hub's replacement",
        180,
        || net.joiner.saved_epoch() == Some(1),
        || seen(&net, &h),
    );
    let applied = Instant::now();
    mark("A saved the hub's replacement");
    until(
        "A and the hub's new peer_id hold a normal session",
        180,
        || normal_with(&net.joiner, &new) && hub_normal_with(&h, &[a]),
        || seen(&net, &h),
    );
    let with_hub = Instant::now();
    mark("A and the hub normal");
    for (from, to) in [(&net.joiner, &net.admin), (&net.admin, &net.joiner)] {
        assert!(
            udp_reaches(from, to, 5353, 180),
            "after: no packet from {} reached {} through the hub\n{}",
            from.name,
            to.name,
            seen(&net, &h)
        );
    }
    until(
        "the relayed session between A and B is normal at both ends",
        30,
        || normal_with(&net.admin, &a) && normal_with(&net.joiner, &b),
        || seen(&net, &h),
    );
    let normal = Instant::now();
    let normal_wall = wall_ms();
    mark("A and B normal, data both ways");
    let (a_peers, a_sessions) = peers_of(&net.joiner);
    assert!(
        !a_peers.contains(&old) && !a_sessions.contains(&old),
        "A still holds the hub's old peer_id"
    );
    diag_stop.store(true, Ordering::SeqCst);
    for t in diag_threads {
        t.join().unwrap();
    }
    let a_alarms = {
        let live = net.joiner.daemon().live().expect("running");
        live.observer.node_counts().pair_key_alarms
    };
    let a_ignored = {
        let live = net.joiner.daemon().live().expect("running");
        live.observer.endpoint_counters().pair_key_ignored
    };
    let (hub_alarms, hub_ignored) = diag_pk_counts(&hub_dir, "diag-hub-");
    let role = |me: &[u8; 16], other: &[u8; 16]| if me < other { "R" } else { "O" };
    let hub_status = h.status().unwrap_or_default();
    let secs = |t: Instant| t.duration_since(a_start).as_secs_f64();
    eprintln!(
        "BEHIND: after A's start: applied {:.1} s, normal with the hub {:.1} s, normal with \
         data both ways to B {:.1} s; A's pair keys before {a_pairs_before}; roles for the \
         first session: A (vs the old peer_id) {}, the hub (vs A) {}; after the apply: A \
         (vs the new peer_id) {}; wrong tags (pk alarms): A {a_alarms}, hub {hub_alarms}; \
         pair-key frames ignored: A {a_ignored}, hub {hub_ignored}; ids: A {} old {} new {}",
        secs(applied),
        secs(with_hub),
        secs(normal),
        role(&a, &old),
        if role(&new, &a) == "R" { "R" } else { "O" },
        role(&a, &new),
        hex::encode(&a[..4]),
        hex::encode(&old[..4]),
        hex::encode(&new[..4]),
    );
    eprintln!("BEHIND hub switch:\n{}", switch_lines(&net.hub_a));
    eprintln!(
        "BEHIND hub status alarms: {:?}",
        hub_status
            .split("\"alarms\":")
            .nth(1)
            .map(|x| x.chars().take(600).collect::<String>())
    );
    let logs = k5net_daemon::log::take();
    diag_print(
        &hub_dir,
        start_wall - 1_000,
        normal_wall + 1_000,
        &format!(
            "A {} B {} old hub {} new hub {}; hub at {}; ports A {:?} B {:?}",
            hex::encode(&a[..4]),
            hex::encode(&b[..4]),
            hex::encode(&old[..4]),
            hex::encode(&new[..4]),
            net.hub_a.real,
            ports_of(&net.joiner),
            ports_of(&net.admin)
        ),
        &logs,
    );
    h.stop();
    net.end();
}

// ---------------------------------------------------------------------------------------
// A lost machine (control §7): `k5net suspend` and `k5net reinstate`, through real
// daemons.

/// The test network with the joiner's machine a member of entry 0 as `guest` (role
/// server), every machine's start-up state made and no daemon started.
fn guest_network() -> Net {
    let net = machines();
    let rec = net.desk.join("joiner.record");
    let (c, out, err) = net
        .joiner
        .tool(&["network", "record", rec.to_str().unwrap()]);
    assert_eq!(c, 0, "{out}{err}");
    let conf = net.desk.join("network.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let signer_line = "member signer.record sig signer 198.18.0.23 2001:2:0:23::1\n";
    assert!(text.contains(signer_line), "{text}");
    std::fs::write(
        &conf,
        text.replace(
            signer_line,
            &format!(
                "{signer_line}member joiner.record guest server 198.18.0.177 2001:2:0:4077::1\n"
            ),
        ),
    )
    .unwrap();
    founded(&net);
    let (c, out, err) = net
        .joiner
        .tool(&["network", "start", &desk(&net, "lab.entry0")]);
    assert_eq!(c, 0, "{out}{err}");
    net
}

/// `k5net status` of `m`, as a person reads it.
fn said(m: &Machine) -> String {
    let (c, out, err) = m.ctl(&["status"]);
    assert_eq!(c, 0, "{}: {out}{err}", m.name);
    out
}

/// The status's line of the suspension in force at `m` against `who`, if there is one.
fn suspended_line(m: &Machine, who: &str) -> Option<String> {
    said(m)
        .lines()
        .find(|l| l.trim_start().starts_with(&format!("SUSPENDED: {who}")))
        .map(|l| l.trim().to_string())
}

/// `k5net suspend …` on machine `m`, its keys from `soft`.
fn suspend_on(m: &Machine, soft: &Soft, words: &[&str]) -> (i32, String, String) {
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
    args.push("--config".into());
    args.push(m.conf_str());
    let mut out = Vec::new();
    let (code, err) = match tools::suspend::run(&P, &args, &mut out, soft) {
        Ok(()) => (0, String::new()),
        Err(f) => (f.code, f.msg),
    };
    (code, String::from_utf8(out).unwrap(), err)
}

/// The notice in a file `k5net suspend` wrote.
fn notice_in(file: &str) -> k5control::objects::Notice {
    let messages = k5control::file::read(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!((messages.len(), messages[0].ctype), (1, 0x15));
    k5control::objects::Notice::decode(&messages[0].body).unwrap()
}

/// `notice` as a file on the desk, each of its approvals' signatures with one bit
/// changed.
fn flipped(net: &Net, notice: &k5control::objects::Notice, name: &str) -> String {
    let mut bad = notice.clone();
    for (_, sig) in &mut bad.approvals {
        sig[40] ^= 1;
    }
    let message = k5control::file::Message {
        ctype: 0x15,
        body: bad.encode(),
    };
    control_file(net, name, &[message])
}

/// A lost machine, on a network with ONE approval for a removal and two for the rest:
/// - stale knowledge (no `HEAD` yet, or no daemon to ask) signs nothing; `--stale` goes
///   ahead;
/// - an unknown machine, two approvals where one is needed, one where two are, and this
///   very machine without its switch: refused, and no notice is in force anywhere;
/// - **with the signer down, one command and one approval cut the guest off** at the
///   admin's machine and at both hubs: no session but the hubs' door, no traffic either
///   way; the status of each names the machine, the notice, the key and the age, as text
///   and as JSON, and the age outlives a restart;
/// - a second notice against it, and a second `suspend`, are refused, and the status
///   names the second notice as seen;
/// - a notice with a changed signature is refused by the tool and by the daemon;
/// - a reinstate with one approval is refused by the tool and by the signer; with two it
///   lifts both notices, and traffic crosses again; a lifted notice stays dead;
/// - a notice made as a file on a machine whose daemon is down is given to a hub, spreads
///   from it, and reaches the first machine with its next session;
/// - the guest itself, which nobody has told, has the notice from a hub's door at its
///   next handshake there (K5P §2, paths §7.1), and then starts no other for as long as
///   it is suspended and no session is due its renewal; each reinstate reaches it with
///   nothing carried to it, whichever way it had the notice.
#[test]
fn a_lost_machine_is_cut_off_with_the_signer_down_and_let_back_in() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut net = guest_network();
    let (t1, t2) = (desk(&net, "t1"), desk(&net, "t2"));
    let (t1, t2) = (t1.as_str(), t2.as_str());
    let guest = net.joiner.id;
    let guest_hex = hex::encode(&guest);
    let guest_hex = guest_hex.as_str();
    let t1_fp = tools::key_fp(&P, &Token::read(&P, Path::new(t1)).unwrap().record);
    let suspend = ["suspend", "guest", "--token", t1, "--confirm", guest_hex];

    // ---- Stale: no daemon to ask, then a daemon that has heard nobody.
    let (c, out, err) = net.admin.tool(&suspend);
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("refused on stale knowledge"), "{err}");
    assert!(err.contains("did not answer"), "{err}");
    net.admin.start();
    until(
        "the admin's daemon runs",
        30,
        || net.admin.ready(),
        || net.where_all(),
    );
    let (c, out, err) = net.admin.tool(&suspend);
    assert_eq!(c, 1, "{out}{err}");
    assert!(
        err.contains("no HEAD has come since this machine's daemon started"),
        "{err}"
    );
    assert!(
        said(&net.admin).contains("last HEAD from a hub or the signer: none since"),
        "{}",
        said(&net.admin)
    );
    // Told to go ahead, it is signed: here into a file only, the second notice of below.
    let second = desk(&net, "second.notice");
    let mut words = suspend.to_vec();
    words.extend(["--stale", "--file-only", "--out", second.as_str()]);
    let (c, out, err) = net.admin.tool(&words);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("GOING AHEAD ON STALE KNOWLEDGE"), "{out}");
    assert!(out.contains("guest (server"), "{out}");
    assert!(out.contains("is NOT cut off until"), "{out}");
    assert_eq!(mode(Path::new(&second)), 0o600);
    let second_id = hex::encode(&notice_in(&second).notice_id);

    // ---- The whole network, and the guest in touch with the admin's machine.
    for m in [
        &mut net.hub_a,
        &mut net.hub_b,
        &mut net.signer,
        &mut net.joiner,
    ] {
        m.start();
    }
    let (hub_a, hub_b, admin) = (net.hub_a.id, net.hub_b.id, net.admin.id);
    until(
        "every machine runs, the signer caught up, and the members hold sessions with both hubs",
        90,
        || {
            net.all().iter().all(|m| m.ready())
                && net.signer.status().contains("caught up: true")
                && [&net.admin, &net.joiner]
                    .iter()
                    .all(|m| session_and_want(m, &hub_a).0 && session_and_want(m, &hub_b).0)
                && number_after(&said(&net.admin), "last HEAD from a hub or the signer: ").is_some()
        },
        || net.where_all(),
    );
    assert!(
        udp_reaches(&net.admin, &net.joiner, 5353, 60),
        "no packet reached the guest before it was cut off\n{}",
        net.where_all()
    );
    assert!(
        udp_reaches(&net.joiner, &net.admin, 5354, 60),
        "no packet from the guest before it was cut off\n{}",
        net.where_all()
    );

    // ---- Refused before anything is signed.
    let (hub_hex, admin_hex) = (hex::encode(&hub_b), hex::encode(&admin));
    let (hub_hex, admin_hex) = (hub_hex.as_str(), admin_hex.as_str());
    for (words, want) in [
        (
            vec!["suspend", "nobody", "--token", t1],
            "no single member of that name",
        ),
        (
            vec!["suspend", "guest", "--token", t1, "--token", t2],
            "needs exactly 1 more approval(s), and 2 key file(s)",
        ),
        (
            vec![
                "suspend",
                &hub_hex[..12],
                "--token",
                t1,
                "--confirm",
                hub_hex,
            ],
            "needs exactly 2 more approval(s), and 1 key file(s)",
        ),
        (
            vec!["suspend", "alpha", "--token", t1, "--confirm", admin_hex],
            "give --this-machine too",
        ),
        (
            vec!["suspend", "guest", "--token", t1, "--confirm", admin_hex],
            "is not the peer id of the machine shown",
        ),
    ] {
        let (c, out, err) = net.admin.tool(&words);
        assert_eq!(c, 1, "{words:?}: {out}{err}");
        assert!(err.contains(want), "{words:?}: {err}");
    }
    let (c, _, err) = net.admin.tool(&["suspend", "guest"]);
    assert_eq!(c, 2, "{err}");
    assert!(
        err.contains("needs 1 approval(s), and 0 are given"),
        "{err}"
    );
    // An approver's own machine, asked for from another machine.
    for t in ["t1", "t2"] {
        let to = net.hub_a.dir.join(t);
        std::fs::copy(net.desk.join(t), &to).unwrap();
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let hub_t1 = net.hub_a.dir.join("t1").display().to_string();
    let (c, out, err) = net.hub_a.tool(&["suspend", "alpha", "--token", &hub_t1]);
    assert_eq!(c, 1, "{out}{err}");
    assert!(
        err.contains("give --approver-machine too")
            && err.contains("does not take its approval key away"),
        "{err}"
    );
    // Shown, and nothing signed, without the yes.
    let (c, out, err) = net.admin.tool(&suspend[..4]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains(&format!(
            "CUT OFF guest (server, peer {}) from network",
            &guest_hex[..8]
        )) && out.contains("undoing it takes two approvals")
            && out.contains(&format!("--confirm {guest_hex}")),
        "{out}"
    );
    for m in net.all() {
        assert!(!said(m).contains("SUSPENDED"), "{}: {}", m.name, said(m));
    }

    // ---- The signer goes down; one command, one approval.
    net.signer.stop();
    let (c, out, err) = net.admin.tool(&suspend);
    println!("---- k5net suspend guest:\n{out}{err}----");
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains(
            "cut off at this machine: its daemon has acted on the notice and dropped guest"
        ),
        "{out}"
    );
    assert!(
        out.contains("sent on to 2 hubs and 0 other machines"),
        "{out}"
    );
    let first = after(&out, "the notice's file: ").to_string();
    let notice = notice_in(&first);
    assert_eq!((notice.approvals.len(), notice.epoch), (1, 0));
    let first_id = hex::encode(&notice.notice_id);
    until(
        "the admin's machine and both hubs hold the notice in force",
        30,
        || {
            [&net.admin, &net.hub_a, &net.hub_b]
                .iter()
                .all(|m| suspended_line(m, "guest ").is_some_and(|l| l.contains(&first_id)))
        },
        || net.where_all(),
    );
    until(
        "the admin's machine holds no session with the guest",
        10,
        || !session_and_want(&net.admin, &guest).0,
        || net.where_all(),
    );
    for hub in [&net.hub_a, &net.hub_b] {
        assert!(
            !normal_with(hub, &guest),
            "{}: a normal session with a suspended machine",
            hub.name
        );
    }
    assert!(
        !udp_reaches(&net.admin, &net.joiner, 5355, 5),
        "a packet reached the machine that was cut off"
    );
    assert!(
        !udp_reaches(&net.joiner, &net.admin, 5356, 5),
        "a packet came from the machine that was cut off"
    );
    // The guest is told at a hub's door: its packets above went unanswered, so its next
    // handshake with each hub is at most `DEAD_AFTER` (15 s) away.
    until(
        "the guest holds the notice against itself, and no session with the admin's machine",
        40,
        || {
            suspended_line(&net.joiner, "guest ").is_some_and(|l| l.contains(&first_id))
                && !session_and_want(&net.joiner, &admin).0
        },
        || {
            format!(
                "the guest: {}\nhub A: {}\n{}",
                said(&net.joiner),
                said(&net.hub_a),
                net.where_all()
            )
        },
    );
    // All of that with the signer down. It is back from here.
    net.signer.start();
    // And the guest is quiet from then on: without the door it handshook every 15 s for good.
    // (Its first own notice to the other hub starts one more, Control §7: settled first.)
    let shakes = |hub: &Machine| {
        let (_, json, _) = hub.ctl(&["status", "--json"]);
        json_peer_num(&json, &guest, "handshakes").expect("the guest's entry at the hub")
    };
    std::thread::sleep(Duration::from_secs(20));
    let before = [shakes(&net.hub_a), shakes(&net.hub_b)];
    std::thread::sleep(Duration::from_secs(35));
    assert_eq!(
        before,
        [shakes(&net.hub_a), shakes(&net.hub_b)],
        "the suspended guest went on handshaking"
    );
    // Hub to member still works: only the guest is out.
    assert!(session_and_want(&net.admin, &hub_a).0 && session_and_want(&net.admin, &hub_b).0);

    // ---- The status: the machine, the notice, the key and the age (control §7).
    let line = suspended_line(&net.hub_a, "guest ").unwrap();
    let key = 1 + roster_of(&net.admin)
        .log()
        .state()
        .admin
        .iter()
        .position(|k| tools::key_fp(&P, k) == t1_fp)
        .unwrap();
    for want in [
        format!("guest (server, peer {guest_hex}): notice {first_id}, "),
        format!("signed by approval key {key} of 2 (fingerprint {t1_fp}), arrived "),
        " s ago; given to ".to_string(),
    ] {
        assert!(line.contains(&want), "{want}: {line}");
    }
    let (_, json, _) = net.hub_a.ctl(&["status", "--json"]);
    let want = format!(
        r#""suspensions":[{{"peer_id":"{guest_hex}","name":"guest","role":"server","notice_id":"{first_id}","signed_by":[{{"key":{key},"of":2,"fingerprint":"{t1_fp}"}}],"arrived_s":"#
    );
    assert!(json.contains(&want), "{want}\n{json}");
    assert!(json.contains(r#""last_head_s":"#), "{json}");
    for m in [&net.admin, &net.hub_a] {
        let doc = app_status(m);
        assert!(doc.contains(&want), "{}: {doc}", m.name);
        assert!(
            doc.contains(r#""state":"suspended""#) && !doc.contains(r#""state":"removed""#),
            "{}: {doc}",
            m.name
        );
    }
    // The age outlives a restart: the arrival is on the disk, not "before this start".
    net.admin.stop();
    net.admin.start();
    until(
        "the admin's machine, started again, holds the suspension with its age",
        60,
        || {
            net.admin.ready()
                && suspended_line(&net.admin, "guest ")
                    .is_some_and(|l| number_after(&l, ", arrived ").is_some_and(|s| s < 600))
                && session_and_want(&net.admin, &hub_a).0
                && session_and_want(&net.admin, &hub_b).0
        },
        || format!("{}\n{}", said(&net.admin), net.where_all()),
    );

    // ---- Again: refused; and another good notice against it is seen, not acted on.
    let (c, out, err) = net.admin.tool(&suspend);
    assert_eq!(c, 1, "{out}{err}");
    assert!(
        err.contains("is suspended already") && err.contains(&first_id),
        "{err}"
    );
    let (c, out, err) = net.admin.ctl(&["import", &second]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("1: refused"), "{out}");
    until(
        "the status names the other notice",
        10,
        || {
            suspended_line(&net.admin, "guest ").is_some_and(|l| {
                l.contains(&format!("other notices against it seen here: {second_id}"))
            })
        },
        || said(&net.admin),
    );

    // ---- The reinstate: the signer is back; one approval is refused.
    until(
        "the signer caught up again",
        90,
        || net.signer.status().contains("caught up: true"),
        || net.where_all(),
    );
    let (c, out, err) = net.admin.tool(&["reinstate", "alpha", "--token", t1]);
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("is not suspended here"), "{err}");
    let (c, out, err) = net.admin.tool(&["reinstate", "guest", "--token", t1]);
    assert_eq!(c, 0, "{out}{err}");
    let entry = after(&out, "\nentry ").to_string();
    let lone = desk(&net, "lone.approved");
    let (c, out, err) = net.admin.tool(&[
        "reinstate",
        "guest",
        "--token",
        t1,
        "--confirm",
        &entry,
        "--out",
        &lone,
    ]);
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("needs exactly 2 token approvals"), "{err}");
    assert!(!Path::new(&lone).exists());
    let back = desk(&net, "back.approved");
    let (c, out, err) = net.admin.tool(&[
        "reinstate",
        "guest",
        "--token",
        t1,
        "--token",
        t2,
        "--confirm",
        &entry,
        "--out",
        &back,
    ]);
    println!("---- k5net reinstate guest:\n{out}{err}----");
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains(&format!("LIFTS suspension {first_id} of guest (server"))
            && out.contains(&format!(
                "LIFTS suspension {second_id} of an unknown notice"
            ))
            && out.contains("needs 2 token approvals"),
        "{out}"
    );
    // The same entry with one approval, given to the signer: refused (`SUBMIT_RESULT` 3).
    let mut one = SignedEntry::decode(&std::fs::read(&back).unwrap()).unwrap();
    one.approvals.truncate(1);
    let one_submit = desk(&net, "one.submit");
    std::fs::write(
        &one_submit,
        k5control::frames::Frame::Submit(one.encode()).encode().1,
    )
    .unwrap();
    let (c, out, err) = net.admin.ctl(&["publish", "23", &one_submit]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "the signer refuses a reinstate with one approval",
        30,
        || net.admin.status().contains("SUBMIT_RESULT code 3"),
        || net.where_all(),
    );
    assert!(suspended_line(&net.admin, "guest ").is_some());
    // With both, the guest is back at every machine, and traffic crosses.
    let (c, out, err) = net.admin.ctl(&["publish", "23", &format!("{back}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "the reinstate is applied everywhere, the guest included",
        240,
        || {
            [&net.admin, &net.hub_a, &net.hub_b, &net.joiner]
                .iter()
                .all(|m| m.saved_epoch() == Some(1) && !said(m).contains("SUSPENDED"))
        },
        || net.where_all(),
    );
    assert!(
        udp_reaches(&net.admin, &net.joiner, 5357, 120)
            && udp_reaches(&net.joiner, &net.admin, 5358, 60),
        "no traffic with the guest after it was let back in\n{}",
        net.where_all()
    );
    let (c, out, err) = net.admin.tool(&["suspend", "--from", &second]);
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("a lifted notice stays dead"), "{err}");

    // ---- By file: made where the daemon is down, given to a hub, spread from there.
    net.admin.stop();
    let third = desk(&net, "third.notice");
    let mut words = suspend.to_vec();
    words.extend(["--stale", "--out", third.as_str()]);
    let (c, out, err) = net.admin.tool(&words);
    assert_eq!(c, 1, "{out}{err}");
    assert!(
        err.contains("this machine's daemon did not take it") && err.contains(&third),
        "{err}"
    );
    let bad = flipped(&net, &notice_in(&third), "third.bad");
    let (c, out, err) = net.hub_a.tool(&["suspend", "--from", &bad]);
    assert_eq!(c, 1, "{out}{err}");
    assert!(
        err.contains("does not verify") && out.is_empty(),
        "{out}{err}"
    );
    let (c, out, err) = net.hub_a.ctl(&["import", &bad]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("1: refused"), "{out}");
    assert!(suspended_line(&net.hub_a, "guest ").is_none());
    let (c, out, err) = net.hub_a.tool(&["suspend", "--from", &third]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("cut off at this machine"), "{out}");
    until(
        "hub B holds the notice too, and drops the guest",
        30,
        || suspended_line(&net.hub_b, "guest ").is_some() && !normal_with(&net.hub_b, &guest),
        || net.where_all(),
    );
    net.admin.start();
    until(
        "the admin's machine is given the notice with its next session",
        90,
        || net.admin.ready() && suspended_line(&net.admin, "guest ").is_some(),
        || net.where_all(),
    );

    // ---- A guest given the notice by a file, before any hub has told it, is let back in
    // over the network too.
    let (c, out, err) = net.joiner.ctl(&["import", &third]);
    assert_eq!(c, 0, "{err}");
    assert!(
        out.contains("1: acted on") || out.contains("1: held already"),
        "{out}"
    );
    // The status's list is the loop's tracker's, made after the import is answered.
    until(
        "the guest's status shows the notice it was given",
        10,
        || suspended_line(&net.joiner, "guest ").is_some(),
        || net.where_all(),
    );
    let reinstate = ["reinstate", "guest", "--token", t1, "--token", t2];
    let (c, out, err) = net.admin.tool(&reinstate);
    assert_eq!(c, 0, "{out}{err}");
    let entry = after(&out, "\nentry ").to_string();
    let again = desk(&net, "again.approved");
    let mut words = reinstate.to_vec();
    words.extend(["--confirm", entry.as_str(), "--out", again.as_str()]);
    let (c, out, err) = net.admin.tool(&words);
    assert_eq!(c, 0, "{out}{err}");
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "23", &format!("{again}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "the second reinstate is applied at the hubs and the admin's machine",
        60,
        || {
            [&net.admin, &net.hub_a, &net.hub_b]
                .iter()
                .all(|m| m.saved_epoch() == Some(2) && !said(m).contains("SUSPENDED"))
        },
        || net.where_all(),
    );
    until(
        "the guest is let back in with nothing carried to it",
        120,
        || net.joiner.saved_epoch() == Some(2) && suspended_line(&net.joiner, "guest ").is_none(),
        || net.where_all(),
    );
    assert!(
        udp_reaches(&net.admin, &net.joiner, 5359, 120),
        "no traffic with the guest after the second reinstate\n{}",
        net.where_all()
    );
    net.end();
}

/// A hub takes two approvals (control §7), on a real network of two approvers, after a
/// re-root:
/// - one approver alone writes a `.partial`, and nobody is cut off: the daemon refuses it
///   and the tool asks for the other approval; a cancelled Touch ID, the same approver
///   twice and a changed signature sign and write nothing;
/// - the notice carries the epoch of the last re-root this machine applied;
/// - with the second approval, and the signer down, hub B is cut off at hub A and at the
///   admin's machine, and the members go on through hub A.
#[test]
fn cutting_a_hub_off_takes_two_approvers() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut net, soft) = approvers_running();
    let hub_b = net.hub_b.id;
    let hub_hex = hex::encode(&hub_b);

    // ---- A re-root first, by both: the notice's epoch is then not 0.
    std::fs::write(net.desk.join("move.plan"), "hold-one 172800\n").unwrap();
    let mut file = desk(&net, "move.unapproved");
    let (c, out, err) =
        net.admin
            .tool(&["reroot", "build", &desk(&net, "move.plan"), "--out", &file]);
    assert_eq!(c, 0, "{out}{err}");
    let id = after(&out, "RE-ROOT entry ").to_string();
    for (name, to) in [("alice", "move.partial"), ("bob", "move.approved")] {
        let to = desk(&net, to);
        let (c, out, err) = approve_on(
            &net.admin,
            &soft,
            &[
                "approve",
                &file,
                "--approver",
                name,
                "--confirm",
                &id,
                "--out",
                &to,
            ],
        );
        assert_eq!(c, 0, "{name}: {out}{err}");
        file = to;
    }
    let (c, out, err) = net.admin.ctl(&["publish", "23", &format!("{file}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    let id: [u8; 32] = hex::decode(&id).unwrap();
    until(
        "every machine applied the re-root",
        60,
        || {
            [&net.hub_a, &net.hub_b, &net.signer, &net.admin]
                .iter()
                .all(|m| roster_of(m).log().last_reroot() == id)
        },
        || net.where_all(),
    );
    let epoch = roster_of(&net.admin).log().last_reroot_epoch();
    assert!(epoch > 0);

    // ---- One approver: a partial, and nothing is cut off.
    let signed = soft.signed.get();
    let (c, out, err) = suspend_on(
        &net.admin,
        &soft,
        &[&hub_hex, "--approver", "alice-cancels"],
    );
    assert_eq!(c, 1, "{out}{err}");
    assert!(err.contains("Touch ID was cancelled"), "{err}");
    let (c, out, err) = suspend_on(
        &net.admin,
        &soft,
        &[&hub_hex, "--approver", "alice", "--show"],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("it is a HUB"), "{out}");
    assert_eq!(soft.signed.get(), signed);
    let partial = desk(&net, "hub.partial");
    let (c, out, err) = suspend_on(
        &net.admin,
        &soft,
        &[&hub_hex, "--approver", "alice", "--out", &partial],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains("approved by 1 of the 2 approvals it needs (alice)")
            && out.contains("is NOT cut off yet"),
        "{out}"
    );
    let notice = notice_in(&partial);
    assert_eq!(notice.epoch, epoch, "the last applied re-root's epoch");
    assert_eq!(notice.approvals.len(), 1);
    let (c, out, err) = net.admin.ctl(&["import", &partial]);
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("1: refused"), "{out}");
    let signed = soft.signed.get();
    let bad = flipped(&net, &notice, "hub.bad");
    for (words, code, want) in [
        (
            vec!["--from", partial.as_str()],
            2,
            "needs 2 approval(s), and 1 are given",
        ),
        (
            vec!["--from", partial.as_str(), "--approver", "alice"],
            1,
            "has approved this notice already",
        ),
        (
            vec!["--from", bad.as_str(), "--approver", "bob"],
            1,
            "does not verify",
        ),
    ] {
        let (c, out, err) = suspend_on(&net.admin, &soft, &words);
        assert_eq!(c, code, "{words:?}: {out}{err}");
        assert!(err.contains(want), "{words:?}: {err}");
    }
    assert_eq!(soft.signed.get(), signed, "nothing was signed");
    for m in [&net.hub_a, &net.admin] {
        assert!(!said(m).contains("SUSPENDED"), "{}: {}", m.name, said(m));
        assert!(session_and_want(m, &hub_b).0, "{}", m.name);
    }

    // ---- The second approver, the signer down.
    net.signer.stop();
    let whole = desk(&net, "hub.notice");
    let (c, out, err) = suspend_on(
        &net.admin,
        &soft,
        &["--from", &partial, "--approver", "bob", "--out", &whole],
    );
    println!("---- k5net suspend --from (the second approver):\n{out}{err}----");
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains("sent on to 1 hub and 0 other machines"),
        "{out}"
    );
    let notice = notice_in(&whole);
    assert_eq!(notice.approvals.len(), 2);
    until(
        "hub A holds the notice, and neither machine a normal session with hub B",
        30,
        || {
            suspended_line(&net.hub_a, "hub ").is_some_and(|l| {
                l.contains(&format!("hub {hub_hex}: notice "))
                    && l.contains(&tools::key_fp(&P, &soft_record(0x51)))
                    && l.contains(&tools::key_fp(&P, &soft_record(0x52)))
            }) && !normal_with(&net.hub_a, &hub_b)
                && !normal_with(&net.admin, &hub_b)
        },
        || net.where_all(),
    );
    assert!(session_and_want(&net.admin, &net.hub_a.id).0);
    net.end();
}

/// What the door is for (control §7, drafts 146 and 147), through real daemons. A thief
/// with bob's key cuts off the machine alice approves on, with one approval, and then
/// approves a held re-root alone. The cut-off machine is told by a hub, asks it what is on
/// hold and holds the re-root too; alice vetoes it there; the veto goes back through the
/// door, and every machine drops the re-root. (The daemon is started again where the test
/// would otherwise wait up to 120 s for a session's renewal.)
#[test]
fn a_suspended_approver_is_given_a_held_reroot_at_the_door_and_its_veto_drops_it() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut net, soft) = approvers_running();
    let (c, out, err) = suspend_on(
        &net.hub_a,
        &soft,
        &["alpha", "--approver", "bob", "--approver-machine"],
    );
    assert_eq!(c, 0, "{out}{err}");
    until(
        "both hubs hold the notice",
        30,
        || {
            [&net.hub_a, &net.hub_b]
                .iter()
                .all(|m| suspended_line(m, "alpha ").is_some())
        },
        || net.where_all(),
    );
    net.admin.stop();
    net.admin.start();
    until(
        "the approver's machine is told at a hub's door",
        60,
        || net.admin.ready() && suspended_line(&net.admin, "alpha ").is_some(),
        || net.where_all(),
    );

    // The held re-root, made and approved on another machine.
    let on_a = |f: &str| net.hub_a.dir.join(f).display().to_string();
    let (plan, bare, held_file) = (on_a("hold.plan"), on_a("hold.bare"), on_a("hold.approved"));
    std::fs::write(&plan, "hold-one 172800\n").unwrap();
    let (c, out, err) = net.hub_a.tool(&["reroot", "build", &plan, "--out", &bare]);
    assert_eq!(c, 0, "{out}{err}");
    let id = after(&out, "RE-ROOT entry ").to_string();
    let (c, out, err) = approve_on(
        &net.hub_a,
        &soft,
        &[
            "approve",
            &bare,
            "--approver",
            "bob",
            "--held",
            "--confirm",
            &id,
            "--out",
            &held_file,
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    let (c, out, err) = net
        .hub_a
        .ctl(&["publish", "23", &format!("{held_file}.submit")]);
    assert_eq!(c, 0, "{out}{err}");
    let holds = |m: &Machine| held_lines(m).iter().any(|l| l.contains(&id));
    until(
        "both hubs and the signer hold the re-root",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.signer]
                .iter()
                .all(|m| holds(m))
        },
        || net.where_all(),
    );
    net.admin.stop();
    net.admin.start();
    until(
        "the approver's machine asks at the door and holds it too",
        60,
        || net.admin.ready() && holds(&net.admin),
        || net.where_all(),
    );
    // Started again: the status's list is the loop's tracker's, made after its start.
    until(
        "the approver's machine shows the notice against itself",
        10,
        || suspended_line(&net.admin, "alpha ").is_some(),
        || net.where_all(),
    );

    // Alice's veto of bob's key, on her own machine.
    let bobs = tools::key_fp(&P, &soft_record(0x52));
    let file = desk(&net, "door.veto");
    let base = [bobs.as_str(), "--approver", "alice", "--out", file.as_str()];
    let (c, out, err) = veto_on(&net.admin, &soft, &base);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains(&id), "it names what it voids: {out}");
    let digest = after(&out, "veto digest ").to_string();
    let mut words = base.to_vec();
    words.extend(["--confirm", digest.as_str()]);
    let (c, out, err) = veto_on(&net.admin, &soft, &words);
    assert_eq!(c, 0, "{out}{err}");
    let (c, out, err) = net
        .admin
        .ctl(&["publish", "26", &format!("{file}.publish")]);
    assert_eq!(c, 0, "{out}{err}");
    until(
        "every machine drops the re-root",
        30,
        || {
            [&net.hub_a, &net.hub_b, &net.signer, &net.admin]
                .iter()
                .all(|m| !holds(m))
        },
        || net.where_all(),
    );
    for m in [&net.hub_a, &net.hub_b, &net.signer, &net.admin] {
        assert_eq!(roster_of(m).log().last_reroot_epoch(), 0, "{}", m.name);
    }
    net.end();
}
