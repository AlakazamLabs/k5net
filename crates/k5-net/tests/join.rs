//! Joining through real daemons (control §9.1, §9.2; interface v2.11 to v2.13): four
//! whole daemons, each with its real node (`k5node::Node`) on its control thread, its
//! lanes, its root control socket served by `control::serve`, a stand-in interface, real
//! UDP on loopback and a state directory of its own; every command goes through the
//! command line's own code (`k5net_ctl::cli::run`) to that socket.
//!
//! **The machines.** A hub; the issuer, a member with the admin role (cv1's alpha); the
//! signer's machine, whose daemon runs the signer's role (`role signer`) with its signer
//! key in its own key directory; and the joiner, a machine that has never joined, whose
//! daemon starts with an empty state directory but for its keys. Each machine makes its
//! device key (and the signer's machine its signer key) on its own disk, and its key
//! file with that key's `peer_id` (interface v2.5). cv1's bravo has keys made the same
//! way and never runs.
//!
//! **What the test plays itself,** exactly:
//! - **The network's birth.** Entry 0 is the reference's (`cv1.json`) over the machines'
//!   keys, approved by every token it lists and co-signed with the signer's key READ FROM
//!   THE SIGNER MACHINE'S OWN KEY FILE (as a tool that makes a network on that machine
//!   would); the hub, the issuer and the signer start from the state it gives, with
//!   `top` and `est` 1000, and the signer with signer time 2000 and no signer record (its
//!   node says so in an alarm, and starts as a signer that lost its record: control §5.1).
//! - **The tokens:** two Ed25519 keys of this test alone.
//! - **The issuer's tool** (played here, to watch each node input; the tool is `k5net
//!   add`, `src/tools/invite.rs`, and `tests/network.rs` joins through it): it makes the join
//!   code, the invite, the token's approval of the invite, writes the invite and the code
//!   to files (the code file 0600), and writes the join line. The signer's co-signature
//!   of the invite is asked of the signer daemon's console by `k5net cosign-invite
//!   <file> <out-file>`, and read from the file the signer's daemon wrote. After the
//!   decision it reads the add entry from the file the daemon wrote, has both tokens
//!   approve it, and writes it as a `SUBMIT` for `publish 23`.
//! - **The person** at both screens: the test reads the check code from the joiner's
//!   `k5net join` and from the issuer's `k5net node-status`, and compares them; and it
//!   pastes the join line at `k5net join`'s prompt (`k5net_ctl::cli::run_with` given the
//!   line as the prompt's answer: the prompt that hides it is `k5net_io::tty`'s, tested
//!   on a pseudo-terminal there).
//! - **Minutes passing at one machine:** a node's clock moved forward (`Machine::warp`,
//!   the node's `Now` and its deadlines shifted; the daemon's clock and k5-p's are not):
//!   the hub's by 601 s after the yes (the invite's 600 s run out), the joiner's by 600 s
//!   (its unanswered `J_HELLO`s).
//! - **Loss on the way** (the second test): a UDP hop between the joiner and the hub
//!   ([`Hop`]) that loses large transport datagrams one way when told.
//!
//! Everything else is the daemons': `invite issue` (the code read by the issuer's
//! daemon, the keys derived there, the check key told to the node before the command),
//! the hub's holding the invite, `k5net join` (the join line to the node, the join's
//! handshake as the invite's principal, `J_HELLO` signed with the device key lent from
//! the joiner's key file), the exchange to the two codes, `invite decide … yes` (the add
//! entry written where the command named), the console's refusal of a second yes for a
//! body the guard does not hold, `publish 23` (the signer co-signs, the hub applies the
//! add), step 8 (`J_REFUSED` 2 when the invite ends, the member's handshakes on K5P
//! §9.1's schedule, measured on the joiner's wire against CN162, and the join through
//! the member session, restricted while the joiner is behind the hub: K5P draft 105),
//! the joiner's fetch of the log and its `Ready`, then the hub's normal session; `invite
//! withdraw`, on a second invite; and in the second test the node's own resends of
//! `J_HELLO` at the deadlines it names, its stop at 600 s, and a join that goes on as a
//! member after its session is cut past `J_DONE` (control draft 91).
//!
//! The scenario runs alone (it binds loopback ports and the process clock).

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::io::{self, IoSlice, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::frames::Frame;
use k5control::objects::{Invite, JoinKeys, JoinLine, normalize_code};
use k5control::sig::{HybridSecret, Rnd};
use k5control::state::{Hub, HybridPublic, State};
use k5net_daemon::config::{self, Config};
use k5net_daemon::control::{self, Access};
use k5net_daemon::daemon::{Daemon, Device, Opened};
use k5net_daemon::node::run::{self, OwnedCommand};
use k5net_daemon::node::{
    Answer, Command, ControlNode, Effect, FileId, FreshBytes, Input, Key, KeyKind, Now, OwnRecord,
    PeerId, SessionKind, suites_written,
};
use k5net_daemon::{hex, keyfile};
use k5net_io::{GroConfig, PacketSink, PacketSource};
use k5node::files::{self, Top};
use k5p::wire::Suites;
use k5p_crypto::{Provider, RustCrypto};

const P: RustCrypto = RustCrypto;
/// One scenario at a time.
static SERIAL: Mutex<()> = Mutex::new(());
/// `SUBMIT`'s ctype (control §8.1).
const SUBMIT: u8 = 0x17;
/// The signer's `longest-absence` in its configuration: told to its node after the start.
const LONGEST_ABSENCE: u64 = 86_400;

// ---------------------------------------------------------------------------------------
// The stand-in interface: queues nobody reads (no packet crosses the tunnel here).

struct Queue(UnixDatagram);

impl PacketSource for Queue {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl PacketSink for Queue {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        Ok(parts.iter().map(|p| p.len()).sum())
    }
}

impl AsFd for Queue {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

struct Stand {
    ends: Vec<UnixDatagram>,
}

impl Device for Stand {
    type Queue = Queue;

    fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<Queue>> {
        let mut queues = Vec::new();
        self.ends.clear();
        for _ in 0..lanes {
            let (d, k) = UnixDatagram::pair()?;
            d.set_nonblocking(true)?;
            queues.push(Queue(d));
            self.ends.push(k);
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
// The real node, with what the daemon told it outside its inputs written down.

/// What the control thread told the node by its setters, in order, among the commands
/// that matter here: `seed`, `own-record <peer_id>`, `check-key <invite>`,
/// `longest-absence <s>`, `issue-invite <invite>` (the command's input).
type Told = Arc<Mutex<Vec<(String, Option<OwnRecord>)>>>;

/// What the test counts of a node's inputs and effects.
#[derive(Default)]
struct Seen {
    /// `SignNow`s the node asked for.
    sign_nows: usize,
    /// Each `SignNow`'s key and the input it answered, as the trace writes the input.
    sign_causes: Vec<String>,
    /// `J_HELLO`s it sent (`Send` with ctype 0x20).
    hellos: usize,
    /// `TryAsMember`s it said, and the hub of the last.
    tries: usize,
    try_hub: Option<PeerId>,
    /// `SessionUp`s from that hub (step 8's member session, and the sessions after it),
    /// counted by kind: a joiner holds no roster, so it is behind the hub and its first
    /// member session is `Restricted` (K5P draft 105); the `Normal` one comes only once
    /// the join is over (the joiner level, the pair-key exchange run, then a handshake).
    restricted_ups: usize,
    normal_ups: usize,
    /// The kind of the first of them.
    first_member: Option<SessionKind>,
    /// When the first `Normal` one came.
    normal_at: Option<Instant>,
    /// `Forget`s of that hub.
    try_forgets: usize,
    /// The second yes of each console `Submit` with a confirmation.
    submits: Vec<bool>,
    /// What the node did in answer to each of those `Submit`s: its effects, by kind.
    submit_effects: Vec<Vec<&'static str>>,
    /// Console `CosignInvite`s given.
    cosigns: usize,
    /// `Command::Join`s given.
    joins: usize,
    /// `Tick`s given, and those given before the deadline the node last named.
    ticks: usize,
    early_ticks: usize,
    /// The deadline the node last named (its own clock).
    deadline: Option<u64>,
    /// Heartbeats on a join session are kept from the node (each counted): its first
    /// heartbeat then comes on a member's session, and the node never ends the join
    /// session itself.
    drop_join_beats: bool,
    join_beats_dropped: usize,
    /// The join sessions it was told are up.
    join_sessions: Vec<(PeerId, u32)>,
}

/// The node with what the daemon told it written down, and its clock moved forward by
/// `warp` milliseconds (`World::warp`): the test's stand-in for minutes passing at
/// that machine only. The daemon's clock and k5-p's are not moved.
struct Watched {
    node: k5node::Node,
    told: Told,
    warp: Arc<AtomicU64>,
    seen: Arc<Mutex<Seen>>,
}

impl Watched {
    fn note(&self, what: String, own: Option<OwnRecord>) {
        self.told.lock().unwrap().push((what, own));
    }

    fn warped(&self, now: Now) -> Now {
        Now {
            ms: now.ms + self.warp.load(Ordering::SeqCst),
        }
    }
}

impl ControlNode for Watched {
    fn handle<Q: Provider>(&mut self, p: &Q, now: Now, input: Input<'_>) -> Vec<Effect> {
        let now = self.warped(now);
        if let Input::Command {
            cmd: Command::IssueInvite { invite, .. },
            ..
        } = &input
        {
            self.note(
                format!("issue-invite {}", hex::encode(&invite[34..42])),
                None,
            );
        }
        {
            let mut seen = self.seen.lock().unwrap();
            if let Input::SessionUp {
                peer,
                session,
                kind: SessionKind::Join,
                ..
            } = &input
            {
                seen.join_sessions.push((*peer, *session));
            }
            if let Input::Frame {
                peer,
                session,
                ctype: 0x13,
                ..
            } = &input
                && seen.drop_join_beats
                && seen.join_sessions.contains(&(*peer, *session))
            {
                seen.join_beats_dropped += 1;
                return Vec::new();
            }
            match &input {
                Input::Tick => {
                    seen.ticks += 1;
                    if seen.deadline.is_some_and(|d| now.ms < d) {
                        seen.early_ticks += 1;
                    }
                }
                Input::Command {
                    cmd:
                        Command::Submit {
                            confirm: Some(_),
                            hub_guard,
                            ..
                        },
                    ..
                } => seen.submits.push(*hub_guard),
                Input::Command {
                    cmd: Command::CosignInvite { .. },
                    ..
                } => seen.cosigns += 1,
                Input::Command {
                    cmd: Command::Join { .. },
                    ..
                } => seen.joins += 1,
                Input::SessionUp { peer, kind, .. } if seen.try_hub == Some(*peer) => {
                    seen.first_member.get_or_insert(*kind);
                    match kind {
                        SessionKind::Restricted => seen.restricted_ups += 1,
                        SessionKind::Normal => {
                            seen.normal_ups += 1;
                            seen.normal_at.get_or_insert_with(Instant::now);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        let cause = run::describe_input(&input, false, None);
        let confirmed_submit = matches!(
            &input,
            Input::Command {
                cmd: Command::Submit {
                    confirm: Some(_),
                    ..
                },
                ..
            }
        );
        let effects = self.node.handle(p, now, input);
        let mut seen = self.seen.lock().unwrap();
        if confirmed_submit {
            let kinds = effects
                .iter()
                .map(|e| match e {
                    Effect::SignNow { .. } => "sign-now",
                    Effect::Send { .. } => "send",
                    Effect::Write { .. } | Effect::Append { .. } => "write",
                    Effect::Answer { .. } => "answer",
                    Effect::Status(_) => "status",
                    Effect::Alarm(_) => "alarm",
                    _ => "other",
                })
                .collect();
            seen.submit_effects.push(kinds);
        }
        for e in &effects {
            match e {
                Effect::SignNow { with } => {
                    seen.sign_nows += 1;
                    let cause: String = cause.chars().take(100).collect();
                    seen.sign_causes.push(format!("{with:?} for: {cause}"));
                }
                Effect::Send { ctype: 0x20, .. } => seen.hellos += 1,
                Effect::TryAsMember { hub, .. } => {
                    seen.tries += 1;
                    seen.try_hub = Some(*hub);
                }
                Effect::Forget { peer } if seen.try_hub == Some(*peer) => seen.try_forgets += 1,
                _ => {}
            }
        }
        effects
    }

    fn next_deadline(&self) -> Option<u64> {
        let d = self.node.next_deadline();
        self.seen.lock().unwrap().deadline = d;
        d.map(|d| d.saturating_sub(self.warp.load(Ordering::SeqCst)))
    }

    fn sign<Q: Provider>(
        &mut self,
        p: &Q,
        now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        let now = self.warped(now);
        self.node.sign(p, now, key, fresh)
    }

    fn seed(&mut self, seed: &[u8; 32]) {
        self.note("seed".into(), None);
        ControlNode::seed(&mut self.node, seed);
    }

    fn own_record(&mut self, own: &OwnRecord) {
        let id = k5control::state::peer_id(&P, &own.device);
        self.note(
            format!("own-record {}", hex::encode(&id)),
            Some(own.clone()),
        );
        ControlNode::own_record(&mut self.node, own);
    }

    fn check_key(&mut self, invite_id: [u8; 8], check_key: &[u8; 32]) {
        self.note(format!("check-key {}", hex::encode(&invite_id)), None);
        ControlNode::check_key(&mut self.node, invite_id, check_key);
    }

    fn set_longest_absence(&mut self, seconds: u64) {
        self.note(format!("longest-absence {seconds}"), None);
        ControlNode::set_longest_absence(&mut self.node, seconds);
    }
}

// ---------------------------------------------------------------------------------------
// The machines.

/// The system's generator, for the signatures the test makes.
struct Os;

impl k5control::sig::FreshBytes for Os {
    fn fill(&mut self, out: &mut [u8; 32]) {
        k5net_daemon::random::os_random(out).unwrap();
    }
}

fn scratch(name: &str) -> PathBuf {
    let mut n = [0u8; 4];
    k5net_daemon::random::os_random(&mut n).unwrap();
    let d = std::env::temp_dir().join(format!("k5join-{name}-{}", hex::encode(&n)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A machine's public keys, as it made them on its own disk.
struct Made {
    id: PeerId,
    device: HybridPublic,
    s: [u8; 32],
    ek: Box<[u8; 1184]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Hub,
    Member,
    Signer,
}

/// A daemon running, with its control socket served.
struct Running {
    daemon: Arc<Mutex<Daemon<Stand>>>,
    stop: Arc<AtomicBool>,
    serving: JoinHandle<()>,
}

struct Machine {
    name: &'static str,
    role: Role,
    dir: PathBuf,
    id: PeerId,
    real: SocketAddr,
    virt: SocketAddr,
    inner: Ipv4Addr,
    map: Vec<(SocketAddr, SocketAddr)>,
    told: Told,
    warp: Arc<AtomicU64>,
    seen: Arc<Mutex<Seen>>,
    up: Option<Running>,
}

impl Machine {
    /// A machine's disk with its keys made on it (interface v2.5), and its port.
    fn new(name: &'static str, role: Role, virt: SocketAddr) -> (Machine, Made) {
        let dir = scratch(name);
        let keys = dir.join("keys");
        run::make_signing_key(&keys, KeyKind::Device).unwrap();
        if role == Role::Signer {
            run::make_signing_key(&keys, KeyKind::Signer).unwrap();
        }
        let public = run::signing_public(&P, &keys, KeyKind::Device).unwrap();
        let device = HybridPublic {
            ed: public[..32].try_into().unwrap(),
            mldsa: Box::new(public[32..].try_into().unwrap()),
        };
        let id = run::device_peer_id(&P, &keys).unwrap();
        let key = keyfile::load_or_create_as(&dir, id).unwrap();
        let made = Made {
            id,
            device,
            s: key.static_public(&P),
            ek: Box::new(key.kem(&P).ek),
        };
        let m = Machine {
            name,
            role,
            dir,
            id,
            real: common::free_ports(1),
            virt,
            inner: Ipv4Addr::UNSPECIFIED,
            map: Vec::new(),
            told: Arc::default(),
            warp: Arc::default(),
            seen: Arc::default(),
            up: None,
        };
        (m, made)
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("run").join("k5net.sock")
    }

    fn config(&self, network: [u8; 32]) -> Config {
        let mut text = format!(
            "network-id {}\naddress {}\nmesh 198.18.0.0/24\nlisten {}\nmtu 1400\nrole {}\n\
             state-dir {}\nsocket {}\nuser-socket off\nlog info\n",
            hex::encode(&network),
            self.inner,
            self.real,
            match self.role {
                Role::Hub => "hub",
                Role::Member => "member",
                Role::Signer => "signer",
            },
            self.dir.display(),
            self.socket().display(),
        );
        if self.role == Role::Signer {
            text.push_str(&format!("longest-absence {LONGEST_ABSENCE}\n"));
        }
        let mut cfg = config::parse_bytes(text.as_bytes()).expect("the configuration");
        cfg.address_map = self.map.clone();
        cfg
    }

    /// The node's files at the network's first start: the state after entry 0, `top`
    /// and `est`; the signer's time on the signer's machine.
    fn disk(&self, state: &[u8]) {
        let write = |f: FileId, b: Vec<u8>| std::fs::write(self.dir.join(f.name()), b).unwrap();
        write(FileId::State, state.to_vec());
        write(
            FileId::Top,
            files::top(
                &P,
                &Top {
                    top: 1000,
                    heartbeat: None,
                },
            ),
        );
        write(FileId::Est, files::est(&P, 1000));
        if self.role == Role::Signer {
            write(FileId::SignerTime, files::signer_time(&P, 2000));
        }
    }

    /// The daemon made on this machine's disk, brought up, and its control socket
    /// served (the socket's user is this process's, as root's is in production).
    fn start(&mut self, network: [u8; 32]) {
        let cfg = self.config(network);
        let socket = cfg.socket.clone();
        let key = keyfile::load_or_create_as(&self.dir, self.id).unwrap();
        let node = Watched {
            node: k5node::Node::new(),
            told: Arc::clone(&self.told),
            warp: Arc::clone(&self.warp),
            seen: Arc::clone(&self.seen),
        };
        let mut daemon = Daemon::with_control(
            cfg,
            key,
            self.id,
            Vec::new(),
            Stand { ends: Vec::new() },
            node,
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
            stop,
            serving,
        });
    }

    fn daemon(&self) -> std::sync::MutexGuard<'_, Daemon<Stand>> {
        self.up.as_ref().expect("running").daemon.lock().unwrap()
    }

    /// The node's status now: asked of it (`node-status`'s command), not the last one it
    /// gave by itself, which a stage change without a `Status` effect leaves behind.
    fn status(&self) -> String {
        let Some(port) = self.daemon().port() else {
            return "no node".into();
        };
        match port.call(OwnedCommand::Status, Duration::from_secs(5)) {
            Some(Answer::Done(t)) => t,
            other => format!("no status: {other:?}"),
        }
    }

    /// The control thread's counters and the data loop's, for a failure's message.
    fn counters(&self) -> String {
        let d = self.daemon();
        let view = d.node_view().map(|v| run::summary(&v)).unwrap_or_default();
        let live = d
            .live()
            .map(|l| {
                let st = l.observer.stats();
                format!(
                    "established {} control frames waited {} send_failed_control {}",
                    st.established, st.control_waited, st.send_failed_control
                )
            })
            .unwrap_or_default();
        format!("{view}; {live}")
    }

    fn ready(&self) -> bool {
        self.daemon().node_view().is_some_and(|v| v.ready)
    }

    fn established(&self) -> u64 {
        self.daemon()
            .live()
            .map_or(0, |l| l.observer.stats().established)
    }

    /// `k5net --socket <this machine's> <words…>`: the exit code, what it printed, and
    /// what it said on standard error.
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

    /// `k5net join` with no file, in its own thread, its output as it comes: the person
    /// pastes `line` at the prompt that does not echo it (the prompt itself is
    /// `k5net_io::tty`'s, tested on a pseudo-terminal there).
    fn join_behind(&self, line: &str) -> (JoinHandle<i32>, Arc<Mutex<Vec<u8>>>) {
        let args = vec![
            "--socket".to_string(),
            self.socket().display().to_string(),
            "join".to_string(),
        ];
        let line = line.to_string();
        let out = Arc::new(Mutex::new(Vec::new()));
        let o = Arc::clone(&out);
        let t = std::thread::spawn(move || {
            let mut w = Shared(o);
            let mut err = Shared(Arc::new(Mutex::new(Vec::new())));
            let mut prompted = Vec::new();
            let code = k5net_ctl::cli::run_with(&args, &mut w, &mut err, &mut |p: &str| {
                prompted.push(p.to_string());
                Ok(line.clone())
            });
            assert_eq!(prompted, [k5net_ctl::cli::JOIN_PROMPT]);
            let e = err.0.lock().unwrap().clone();
            w.0.lock().unwrap().extend_from_slice(&e);
            code
        });
        (t, out)
    }

    fn told(&self) -> Vec<String> {
        self.told
            .lock()
            .unwrap()
            .iter()
            .map(|t| t.0.clone())
            .collect()
    }

    fn stop(&mut self) {
        if let Some(r) = self.up.take() {
            r.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            r.serving.join().unwrap();
        }
    }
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

// ---------------------------------------------------------------------------------------
// The network.

/// Entry 0's tokens: Ed25519 keys of this test alone (the Ed25519 half of a hybrid pair
/// signs a digest as a token does: an Ed25519 signature is deterministic, so the first
/// 64 bytes of a hybrid signature over the digest with no label are the token's).
fn tokens() -> Vec<(HybridSecret, [u8; 34])> {
    [0x61u8, 0x62]
        .iter()
        .map(|seed| {
            let k = HybridSecret::from_seed(&P, &[*seed; 32]).expect("a key pair");
            let mut record = [0u8; 34];
            record[0] = 1;
            record[1..33].copy_from_slice(&k.public().ed);
            (k, record)
        })
        .collect()
}

/// A token's signature over a digest.
fn token_sig(k: &HybridSecret, digest: &[u8; 32]) -> [u8; 64] {
    let sig = k.sign(b"", digest, Rnd::fresh(&mut Os)).expect("signs");
    sig[..64].try_into().unwrap()
}

/// The reference's entry 0 (`cv1.json`).
fn cv1_entry0() -> SignedEntry {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/control/ref/tier1/cv1.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let at = text
        .find("\"signed_entry\": \"")
        .expect("signed_entry in cv1.json")
        + 17;
    let hexed = &text[at..at + text[at..].find('"').expect("its end")];
    let bytes: Vec<u8> = (0..hexed.len() / 2)
        .map(|i| u8::from_str_radix(&hexed[2 * i..2 * i + 2], 16).expect("hex"))
        .collect();
    SignedEntry::decode(&bytes).expect("entry 0")
}

/// The signer's key, read from the signer machine's own key file (interface v2.5: a
/// version byte and the seed), as the tool that makes the network there would.
fn signer_key_of(m: &Machine) -> HybridSecret {
    let key = run::read_signing_key(&m.dir.join("keys"), KeyKind::Signer).unwrap();
    let seed: [u8; 32] = key.bytes().try_into().unwrap();
    HybridSecret::from_seed(&P, &seed).expect("a key pair")
}

/// Entry 0 of the test's network over the machines' keys: cv1's, with one hub.
fn birth(
    issuer: &Made,
    bravo: &Made,
    signer: &Made,
    hub: &Made,
    signer_key: &HybridSecret,
) -> (SignedEntry, State) {
    let cv1 = cv1_entry0();
    let Change::Birth(base) = cv1.body.change(&P).expect("a birth") else {
        panic!("cv1's entry 0 is a birth");
    };
    let mut st: State = *base;
    for m in &mut st.members {
        let name: Vec<u8> = m.name.iter().copied().take_while(|b| *b != 0).collect();
        let k = match (&name[..], m.role) {
            (b"alpha", 1) => issuer,
            (b"bravo", _) => bravo,
            (_, 5) => signer,
            _ => panic!("a member of cv1 this test does not know"),
        };
        m.peer_id = k.id;
        m.device = k.device.clone();
        m.s = k.s;
        m.ek_s = k.ek.clone();
        m.suites = Suites::BOTH.byte();
    }
    st.members.sort_by_key(|m| m.peer_id);
    let model = st.hubs[0].clone();
    st.hubs = vec![Hub {
        peer_id: hub.id,
        device: hub.device.clone(),
        s: hub.s,
        ek_s: hub.ek.clone(),
        counter: 0,
        // Both suites, as every record of this world (fixed, not this CPU's: the test
        // does not depend on where it runs). CV1 lists suite 1 alone, which no machine
        // writes (control §3.3), and a hub that lists it alone answers no joiner: its
        // first INIT is in suite 2 (K5P §4.9).
        suites: Suites::BOTH.byte(),
        addr4: [198, 19, 0, 1],
        port4: 5000,
        addr6: model.addr6,
        port6: 5000,
    }];
    let toks = tokens();
    let mut admin: Vec<[u8; 34]> = toks.iter().map(|t| t.1).collect();
    admin.sort();
    st.admin = admin;
    st.signer = signer_key.public().clone();
    // Two tokens and no recovery key: a held form must be allowed (§3.2).
    st.policy.hold_one = 86_400;
    st.policy.hold_with_recovery = 0;
    st.policy.hold_recovery_alone = 0;
    let body = Body {
        network_id: [0; 32],
        epoch: 0,
        prev: [0; 32],
        change_type: 0x00,
        change: st.encode(),
        state_hash: st.hash(&P),
    };
    let digest = body.approval_digest(&P);
    let approvals = st
        .admin
        .iter()
        .enumerate()
        .map(|(i, record)| {
            let (k, _) = toks.iter().find(|t| &t.1 == record).unwrap();
            Approval::Indexed(i as u8, token_sig(k, &digest))
        })
        .collect();
    let mut e = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    e.cosign = Some(
        signer_key
            .sign(b"k5r cosign", &e.cosign_object(), Rnd::fresh(&mut Os))
            .expect("signs"),
    );
    (e, st)
}

// ---------------------------------------------------------------------------------------
// The hop between the joiner and the hub, which loses what the test says.

/// Everything passes.
const PASS: u8 = 0;
/// Every large transport datagram from the joiner to the hub is lost (`J_HELLO`s).
const LOSE_JOINERS_BIG: u8 = 1;
/// The first burst of large transport datagrams from the joiner to the hub is lost (its
/// first `J_HELLO`, in segments), for 500 ms from the first; then everything passes.
const LOSE_FIRST_BURST: u8 = 2;
/// Every large transport datagram from the hub to the joiner is lost (the log's entries
/// and heartbeats; a `J_DONE`, a few bytes, passes).
const LOSE_HUBS_BIG: u8 = 3;

/// A UDP hop on loopback between the joiner and the hub: each sees the other at the
/// hop's address (their address maps say so), and the hop passes datagrams on, losing
/// the ones its mode says. "Large" is 1000 bytes or more of a K5P transport packet
/// (type 6); handshakes, acknowledgements and small frames always pass.
struct Hop {
    addr: SocketAddr,
    mode: Arc<AtomicU8>,
    lost: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Hop {
    fn new(joiner: SocketAddr, hub: SocketAddr) -> Hop {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let addr = sock.local_addr().unwrap();
        let (mode, lost, stop) = (
            Arc::new(AtomicU8::new(PASS)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (m, l, st) = (Arc::clone(&mode), Arc::clone(&lost), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_536];
            let mut burst: Option<Instant> = None;
            // The joiner's lanes are at its first port and the ones after it.
            let from_joiner = |a: SocketAddr| {
                a.ip() == joiner.ip() && (joiner.port()..joiner.port() + 16).contains(&a.port())
            };
            while !st.load(Ordering::SeqCst) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let big = n >= 1000 && buf[0] == 0x06;
                let up = from_joiner(from);
                let lose = big
                    && match (m.load(Ordering::SeqCst), up) {
                        (LOSE_JOINERS_BIG, true) => true,
                        (LOSE_FIRST_BURST, true) => {
                            let t0 = *burst.get_or_insert_with(Instant::now);
                            if t0.elapsed() < Duration::from_millis(500) {
                                true
                            } else {
                                m.store(PASS, Ordering::SeqCst);
                                false
                            }
                        }
                        (LOSE_HUBS_BIG, false) => true,
                        _ => false,
                    };
                if lose {
                    l.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                let to = if up { hub } else { joiner };
                let _ = sock.send_to(&buf[..n], to);
            }
        });
        Hop {
            addr,
            mode,
            lost,
            stop,
            thread: Some(thread),
        }
    }

    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn lost(&self) -> u64 {
        self.lost.load(Ordering::SeqCst)
    }
}

impl Drop for Hop {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct World {
    hub: Machine,
    issuer: Machine,
    signer: Machine,
    joiner: Machine,
    bravo_dir: PathBuf,
    network: [u8; 32],
    state: State,
    hub_s: [u8; 32],
    joiner_made: Made,
    hop: Option<Hop>,
}

impl World {
    fn new() -> World {
        World::made(false)
    }

    /// The world with the joiner and the hub reaching each other through a [`Hop`].
    fn with_hop() -> World {
        World::made(true)
    }

    fn made(hop: bool) -> World {
        let (mut hub, kh) = Machine::new("hub", Role::Hub, "198.19.0.1:5000".parse().unwrap());
        let (mut issuer, ki) =
            Machine::new("issuer", Role::Member, "198.19.0.21:4000".parse().unwrap());
        let (mut signer, ks) =
            Machine::new("signer", Role::Signer, "198.19.0.23:4000".parse().unwrap());
        let (mut joiner, kj) =
            Machine::new("joiner", Role::Member, "198.19.0.30:4000".parse().unwrap());
        let (bravo, kb) = Machine::new("bravo", Role::Member, "198.19.0.22:4000".parse().unwrap());
        let signer_key = signer_key_of(&signer);
        let (e0, state) = birth(&ki, &kb, &ks, &kh, &signer_key);
        drop(signer_key);
        let network = e0.body.entry_id(&P);
        let roster = k5roster::reroot::Machine::start(&P, vec![e0], None)
            .expect("the test network's entry 0 is accepted");
        let state_file = files::state(&P, &roster.saved());
        let inner = |id: &PeerId| {
            Ipv4Addr::from(
                state
                    .members
                    .iter()
                    .find(|m| &m.peer_id == id)
                    .expect("a member")
                    .v4,
            )
        };
        issuer.inner = inner(&issuer.id);
        signer.inner = inner(&signer.id);
        hub.inner = Ipv4Addr::new(198, 18, 0, 201);
        joiner.inner = Ipv4Addr::new(198, 18, 0, 177);
        // Each machine sees the others at their path addresses.
        let pairs: Vec<(SocketAddr, SocketAddr)> = [&hub, &issuer, &signer, &joiner]
            .iter()
            .map(|m| (m.real, m.virt))
            .collect();
        for m in [&mut hub, &mut issuer, &mut signer, &mut joiner] {
            m.map = pairs.clone();
        }
        // Through the hop: the joiner sees the hub at it, and the hub the joiner.
        let hop = hop.then(|| Hop::new(joiner.real, hub.real));
        if let Some(h) = &hop {
            let (hv, jv) = (hub.virt, joiner.virt);
            for (m, other) in [(&mut joiner, hv), (&mut hub, jv)] {
                m.map.retain(|(_, v)| *v != other);
                m.map.push((h.addr, other));
            }
        }
        for m in [&hub, &issuer, &signer] {
            m.disk(&state_file);
        }
        World {
            hub,
            issuer,
            signer,
            joiner,
            bravo_dir: bravo.dir,
            network,
            state,
            hub_s: kh.s,
            joiner_made: kj,
            hop,
        }
    }

    fn all(&self) -> [&Machine; 4] {
        [&self.hub, &self.issuer, &self.signer, &self.joiner]
    }

    /// Each node's status, for a failure's message.
    fn where_all(&self) -> String {
        self.all()
            .iter()
            .map(|m| {
                if m.up.is_some() {
                    format!("{}: {}\n  {}\n", m.name, m.status(), m.counters())
                } else {
                    format!("{}: down\n", m.name)
                }
            })
            .collect()
    }

    /// Waits until `f` holds, at most `secs` seconds; else a failure that says what was
    /// waited for and where each node stands.
    fn until(&self, what: &str, secs: u64, mut f: impl FnMut(&World) -> bool) {
        let end = Instant::now() + Duration::from_secs(secs);
        while !f(self) {
            assert!(
                Instant::now() < end,
                "{what}: not within {secs} s\n{}",
                self.where_all()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn end(mut self) {
        for m in [
            &mut self.hub,
            &mut self.issuer,
            &mut self.signer,
            &mut self.joiner,
        ] {
            m.stop();
            let _ = std::fs::remove_dir_all(&m.dir);
        }
        drop(self.hop.take());
        let _ = std::fs::remove_dir_all(&self.bravo_dir);
    }
}

/// A file of the operator's: written new, mode 0600.
fn write_file(path: &Path, bytes: &[u8]) {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}

/// The six digits after `CHECK CODE ` in a text, if any.
fn code_in(text: &str) -> Option<String> {
    let at = text.find("CHECK CODE ")? + 11;
    let code = text.get(at..at + 6)?;
    code.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| code.to_string())
}

/// The issuer's tool: an invite of `name` at `v4` and `v6` under `code`, approved by the
/// first token, and the signer's co-signature asked of the signer's console by `k5net
/// cosign-invite <file> <out-file>`: the signer's daemon writes the whole invite to the
/// new file. Its id.
fn make_invite(
    w: &World,
    code: &str,
    name: &[u8],
    v4: [u8; 4],
    v6: [u8; 16],
    nonce: u8,
) -> (Invite, [u8; 8]) {
    let code = normalize_code(code).expect("a code");
    let keys = JoinKeys::derive(&P, &w.network, &code).expect("keys");
    let mut n = [0u8; 32];
    n[..name.len()].copy_from_slice(name);
    for m in &w.state.members {
        assert!(
            m.name != n && m.v4 != v4 && m.v6[..8] != v6[..8],
            "the invite's name and addresses are free"
        );
    }
    let mut invite = Invite {
        network_id: w.network,
        invite_id: keys.invite_id,
        psk_commit: keys.psk_commit(&P),
        name: n,
        role: 2,
        v4,
        v6,
        life: 600,
        epoch: 0,
        nonce: [nonce; 16],
        issuer: w.issuer.id,
        approval: (0, [0; 64]),
        signer_sig: Box::new([0; 3373]),
    };
    let toks = tokens();
    let index = w.state.admin.iter().position(|r| r == &toks[0].1).unwrap();
    invite.approval = (index as u8, token_sig(&toks[0].0, &invite.digest(&P)));
    // The signer's console co-signs bytes 0..234 and writes the whole invite.
    let approved = w.signer.dir.join(format!("invite-{nonce:02x}.approved"));
    let signed_file = w.signer.dir.join(format!("invite-{nonce:02x}.signed"));
    write_file(&approved, &invite.signed_part());
    let (c, out, err) = w.signer.ctl(&[
        "cosign-invite",
        approved.to_str().unwrap(),
        signed_file.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "the signer's console: {out}{err}\n{}", w.where_all());
    assert!(
        out.contains(&format!("written to {}", signed_file.display())),
        "{out}"
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&signed_file)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o600,
        "the co-signed invite's file is its owner's"
    );
    let signed =
        Invite::decode(&std::fs::read(&signed_file).unwrap()).expect("the co-signed invite");
    assert_eq!(signed.signed_part(), invite.signed_part());
    // A file that is there already is refused before the signer's node is asked.
    let cosigns = w.signer.seen.lock().unwrap().cosigns;
    let (c, _, err) = w.signer.ctl(&[
        "cosign-invite",
        approved.to_str().unwrap(),
        signed_file.to_str().unwrap(),
    ]);
    assert_eq!(c, 1, "{err}");
    assert!(
        err.contains("exists") && err.contains("nothing was co-signed"),
        "{err}"
    );
    assert_eq!(
        w.signer.seen.lock().unwrap().cosigns,
        cosigns,
        "the node was not asked to co-sign"
    );
    (signed, keys.invite_id)
}

/// The issuer's daemon issues `invite` (its code in a 0600 file), the check key told to
/// its node first, and the hub holds it. Its id in hex.
fn issue(w: &World, invite: &Invite, id: [u8; 8], code: &str, tag: &str) -> String {
    let id_hex = hex::encode(&id);
    let inv_file = w.issuer.dir.join(format!("{tag}.invite"));
    let code_file = w.issuer.dir.join(format!("{tag}.code"));
    write_file(&inv_file, &invite.encode());
    write_file(&code_file, code.as_bytes());
    let (c, out, err) = w.issuer.ctl(&[
        "invite",
        "issue",
        inv_file.to_str().unwrap(),
        code_file.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(out.contains("sent to 1 hub(s)"), "{out}");
    let told = w.issuer.told();
    let ck = told
        .iter()
        .position(|t| *t == format!("check-key {id_hex}"))
        .expect("the check key told");
    assert_eq!(told.get(ck + 1), Some(&format!("issue-invite {id_hex}")));
    w.until("the hub holds the invite", 20, |w| {
        w.issuer.status().contains(&format!(
            "invite {id_hex}: hubs [{} code 0]",
            hex::encode(&w.hub.id[..4])
        ))
    });
    id_hex
}

/// The join line of `code`, through the network's hub.
fn line_of(w: &World, code: &str) -> String {
    let mut addr = [0u8; 16];
    addr[10..].copy_from_slice(&[0xff, 0xff, 198, 19, 0, 1]);
    JoinLine {
        code: normalize_code(code).unwrap(),
        addr,
        port: 5000,
        hub_s: w.hub_s,
        network_id: w.network,
    }
    .write()
}

/// The person compares the two screens (`k5net join`'s output and the issuer's
/// `node-status`); the issuer decides yes (the add entry written where the command says,
/// a second decision refused); the tool has both tokens approve the entry. The approved
/// entry, after checking it adds the joiner's own record under the invite's name.
fn compare_and_decide(
    w: &World,
    shown: &Arc<Mutex<Vec<u8>>>,
    id_hex: &str,
    invite: &Invite,
    tag: &str,
) -> (String, SignedEntry) {
    let joiner_code = || code_in(&String::from_utf8_lossy(&shown.lock().unwrap()));
    w.until("both screens show a code", 60, |w| {
        joiner_code().is_some() && code_in(&w.issuer.status()).is_some()
    });
    let (theirs, mine) = (code_in(&w.issuer.status()).unwrap(), joiner_code().unwrap());
    assert_eq!(theirs, mine, "the two check codes");
    let (c, out, _) = w.issuer.ctl(&["node-status"]);
    assert_eq!(c, 0);
    assert!(out.contains(&format!("CHECK CODE {theirs}")), "{out}");
    let add_file = w.issuer.dir.join(format!("{tag}.add"));
    let (c, out, err) = w.issuer.ctl(&[
        "invite",
        "decide",
        id_hex,
        "yes",
        add_file.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "{out}{err}");
    assert!(
        out.contains(&format!("written to {}", add_file.display())),
        "{out}"
    );
    let (c, _, err) = w.issuer.ctl(&["invite", "decide", id_hex, "no"]);
    assert_eq!(c, 1, "{err}");
    assert!(err.contains("decided already"), "{err}");
    let built = SignedEntry::decode(&std::fs::read(&add_file).unwrap()).expect("the add entry");
    assert!(built.approvals.is_empty() && built.cosign.is_none());
    let Ok(Change::AddMember(added)) = built.body.change(&P) else {
        panic!("not an add")
    };
    assert_eq!(added.peer_id, w.joiner.id, "the joiner's own record");
    assert_eq!(added.name, invite.name);
    assert_eq!(added.device, w.joiner_made.device);
    assert_eq!(added.s, w.joiner_made.s);
    let digest = built.body.approval_digest(&P);
    let toks = tokens();
    let approvals = w
        .state
        .admin
        .iter()
        .enumerate()
        .map(|(i, record)| {
            let (k, _) = toks.iter().find(|t| &t.1 == record).unwrap();
            Approval::Indexed(i as u8, token_sig(k, &digest))
        })
        .collect();
    (mine, SignedEntry { approvals, ..built })
}

/// The tool publishes the approved add as a `SUBMIT` (`publish 23`) from the issuer.
fn publish_add(w: &World, approved: &SignedEntry, tag: &str) {
    let submit_file = w.issuer.dir.join(format!("{tag}.submit"));
    write_file(&submit_file, &Frame::Submit(approved.encode()).encode().1);
    let (c, out, err) = w.issuer.ctl(&[
        "publish",
        &SUBMIT.to_string(),
        submit_file.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "{out}{err}");
}

/// Waits at most `secs` for `k5net join` to end: its exit code and what it showed.
fn join_ended(
    w: &World,
    joining: JoinHandle<i32>,
    shown: &Arc<Mutex<Vec<u8>>>,
    secs: u64,
) -> (i32, String) {
    let t0 = Instant::now();
    while !joining.is_finished() {
        assert!(
            t0.elapsed() < Duration::from_secs(secs),
            "`k5net join` did not end in {secs} s: {}\n{}",
            String::from_utf8_lossy(&shown.lock().unwrap()),
            w.where_all()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let code = joining.join().unwrap();
    let out = String::from_utf8_lossy(&shown.lock().unwrap()).to_string();
    println!("JOIN OUTPUT\n{out}");
    (code, out)
}

/// Step 8's member session at a joiner whose join has just ended (`ended`, the moment
/// `k5net join` was seen to end): the join went through a session of the tried hub's,
/// and the first was `Restricted` (the joiner had no roster, so it was behind the hub:
/// K5P draft 105); then the hub's `Normal` session follows the join, within 30 s. Gives
/// how long after `ended` it came (0 if it came first).
fn normal_after_join(w: &World, ended: Instant) -> Duration {
    {
        let seen = w.joiner.seen.lock().unwrap();
        assert!(
            seen.tries >= 1 && seen.restricted_ups + seen.normal_ups >= 1,
            "joined through step 8's member session: tries {}, restricted {}, normal {}",
            seen.tries,
            seen.restricted_ups,
            seen.normal_ups
        );
        assert_eq!(
            seen.first_member,
            Some(SessionKind::Restricted),
            "the joiner was behind the hub: its first member session is restricted"
        );
    }
    w.until("the tried hub's normal session after the join", 30, |w| {
        w.joiner.seen.lock().unwrap().normal_ups >= 1
    });
    let at = w
        .joiner
        .seen
        .lock()
        .unwrap()
        .normal_at
        .expect("the normal session's time");
    let after = at.saturating_duration_since(ended);
    eprintln!(
        "NORMAL member session {} ms after the join ended",
        after.as_millis()
    );
    after
}

/// CN162's member handshakes in its first case (`vectors/control/ref/node/
/// node-join-silent.json`, "HANDSHAKE joiner hub as a member: no answer … given up at"):
/// each try's start and give-up in seconds, from the first try's start.
fn cn162_tries() -> Vec<(u64, u64)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/control/ref/node/node-join-silent.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let at = text
        .find("\"the session ends after J_REVEAL; the add is signed in the wait\"")
        .expect("CN162's first case");
    let end = at + text[at..].find("\"result\"").expect("its result");
    let mut tries = Vec::new();
    for l in text[at..end].split("\",") {
        let Some(h) = l.find(" > HANDSHAKE joiner hub as a member: no answer") else {
            continue;
        };
        let start: u64 = l[..h]
            .trim()
            .trim_matches('"')
            .trim()
            .parse()
            .expect("a try's second");
        let given: u64 = l
            .rsplit("given up at ")
            .next()
            .unwrap()
            .trim_matches(|c: char| !c.is_ascii_digit())
            .parse()
            .expect("its give-up");
        tries.push((start, given));
    }
    let base = tries.first().expect("tries in CN162").0;
    tries.iter().map(|(s, g)| (s - base, g - base)).collect()
}

#[test]
fn an_issuer_and_a_joiner_compare_codes_and_the_joiner_becomes_a_member() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut w = World::new();
    let network = w.network;
    for m in [&mut w.hub, &mut w.issuer, &mut w.signer, &mut w.joiner] {
        m.start(network);
    }
    // The three machines of the network run; the joiner, which has no state, does not.
    w.until("the hub, the issuer and the signer run", 30, |w| {
        w.hub.ready() && w.issuer.ready() && w.signer.ready()
    });
    assert!(!w.joiner.ready());

    // What each node was told outside its inputs (interface v2.11, v2.12): a fresh seed
    // after the start, first; the public parts of its own keys; the signer's
    // `longest_absence` from its configuration, and nobody else's.
    for m in w.all() {
        let told = m.told();
        assert_eq!(told.first().map(String::as_str), Some("seed"), "{}", m.name);
        assert_eq!(
            told.iter().filter(|t| *t == "seed").count(),
            1,
            "{}",
            m.name
        );
        let own = m.told.lock().unwrap()[1]
            .1
            .clone()
            .expect("own-record second");
        let device = run::signing_public(&P, &m.dir.join("keys"), KeyKind::Device).unwrap();
        assert_eq!(own.device.ed[..], device[..32], "{}", m.name);
        assert_eq!(own.device.mldsa[..], device[32..], "{}", m.name);
        assert_eq!(k5control::state::peer_id(&P, &own.device), m.id);
        let key = keyfile::load_or_create_as(&m.dir, m.id).unwrap();
        assert_eq!(own.s, key.static_public(&P), "{}: S", m.name);
        assert_eq!(own.ek_s[..], key.kem(&P).ek[..], "{}: ekS", m.name);
        // Control §3.3: what this machine writes, 3 with hardware AES and 2 without.
        assert_eq!(own.suites, suites_written());
        assert_ne!(own.suites, 1);
        let absence = told.iter().any(|t| t.starts_with("longest-absence"));
        assert_eq!(absence, m.role == Role::Signer, "{}: {told:?}", m.name);
    }
    assert!(
        w.signer
            .told()
            .contains(&format!("longest-absence {LONGEST_ABSENCE}"))
    );

    // The signer catches up from the hub (it co-signs nothing before, control §5.1), and
    // the issuer has its session with the hub.
    w.until("the signer caught up, the issuer has a session", 60, |w| {
        w.signer.status().contains("caught up: true") && w.issuer.established() >= 1
    });

    // The issuer's tool makes the invite and its files (the signer's console co-signs
    // it through the socket); the issuer's daemon issues it.
    let code_text = "0123-4567-89ab-cdef-ghjk\n";
    let (invite, id) = make_invite(
        &w,
        "0123456789ABCDEFGHJK",
        b"guest",
        [198, 18, 0, 177],
        [0x20, 0x01, 0, 2, 0, 0, 0x40, 0x77, 0, 0, 0, 0, 0, 0, 0, 1],
        0x77,
    );
    let id_hex = issue(&w, &invite, id, code_text, "first");
    let code_file = w.issuer.dir.join("first.code");

    // The join line is never taken from the command line: refused, saying
    // how to give it, before the daemon or its node hears of it.
    let line = line_of(&w, "0123456789ABCDEFGHJK");
    let (c, out, err) = w.joiner.ctl(&["join", &line]);
    assert_eq!(c, 2, "{out}{err}");
    assert!(err.contains("never taken from the command line"), "{err}");
    assert_eq!(w.joiner.seen.lock().unwrap().joins, 0);

    // The joiner joins by the line pasted at the prompt: its stages come as they happen,
    // the check code among them.
    let joined_from = Instant::now();
    let (joining, shown) = w.joiner.join_behind(&line);
    let (mine, approved) = compare_and_decide(&w, &shown, &id_hex, &invite, "first");
    assert_eq!(w.joiner.seen.lock().unwrap().joins, 1);

    // The signer's console, the second yes (control §3.4, interface v2.14): given for a
    // body the guard does not hold (an add, no hub's binding), it is refused in words and
    // nothing is signed; the node was given the second yes as the command line sent it.
    let body_file = w.signer.dir.join("add.body");
    write_file(&body_file, &approved.encode());
    let (c, out, err) = w.signer.ctl(&["submit", body_file.to_str().unwrap()]);
    assert_eq!(c, 0, "the first answer: {out}{err}");
    let entry = hex::encode(&approved.body.entry_id(&P));
    let (signs, answered) = {
        let seen = w.signer.seen.lock().unwrap();
        (seen.sign_nows, seen.submit_effects.len())
    };
    let (c, out, err) = w.signer.ctl(&[
        "submit",
        body_file.to_str().unwrap(),
        "--confirm",
        &entry,
        "--hub-guard",
    ]);
    assert_eq!(
        c, 1,
        "a second yes for a body the guard does not hold: {out}{err}"
    );
    assert!(err.contains("not one the guard holds"), "{err}");
    assert_eq!(w.signer.seen.lock().unwrap().submits.last(), Some(&true));
    // What the node did in answer: the refusal, and no key asked for, nothing saved or
    // sent. (A key the signer asks for meanwhile for its own heartbeat, after a write of
    // its time, is not this command's: each one is listed with its input.)
    {
        let seen = w.signer.seen.lock().unwrap();
        let answer = &seen.submit_effects[answered..];
        assert!(
            answer.len() == 1
                && answer[0].contains(&"answer")
                && !answer[0]
                    .iter()
                    .any(|k| matches!(*k, "sign-now" | "send" | "write")),
            "the node's answer to the second yes: {answer:?}; keys asked meanwhile: {:?}",
            &seen.sign_causes[signs..]
        );
        let from_commands: Vec<&String> = seen.sign_causes[signs..]
            .iter()
            .filter(|c| c.contains(" for: command"))
            .collect();
        assert!(
            from_commands.is_empty(),
            "keys asked by a command: {from_commands:?}"
        );
    }

    // Step 8 (control §9.2, CN162; interface v2.14's `TryAsMember`): the hub's clock moves
    // past the invite's 600 s after the yes, the invite ends while the join session is up
    // (`J_REFUSED` 2, and k5-p told the invite takes no new join handshake:), and
    // the joiner asks the hub for the log by a member's handshake. The hub does not answer
    // until the add is in its state: each try is seen on the joiner's wire.
    let ring = w
        .joiner
        .daemon()
        .live()
        .expect("the joiner's tunnel")
        .observer
        .trace();
    let mut after = ring.start();
    let warped_at = k5net_daemon::clock::Clock::process().now_ms();
    w.hub.warp.store(601_000, Ordering::SeqCst);
    w.until("the joiner was told the invite ended", 30, |w| {
        w.joiner
            .status()
            .contains("the invite ended (J_REFUSED code 2)")
    });
    let ended_open = w
        .hub
        .daemon()
        .live()
        .map_or(0, |l| l.observer.node_counts().invites_ended_open);
    assert!(ended_open >= 1, "k5-p told at InviteOver: {ended_open}");
    let hub_id = w.hub.id;
    {
        let seen = w.joiner.seen.lock().unwrap();
        assert_eq!(
            (seen.tries, seen.try_hub),
            (1, Some(hub_id)),
            "one TryAsMember"
        );
    }
    // Each send of a try is an INIT, whole or in fragments, or a cookie request with or
    // before it (K5P §4.6, §4.8: which, the path's mark and the cookie held decide): the
    // datagrams of one send come within a few milliseconds, and are one instant here.
    let mut inits: Vec<u64> = Vec::new();
    let mut starts: Vec<usize> = Vec::new();
    let t0 = Instant::now();
    while starts.len() < 6 && t0.elapsed() < Duration::from_secs(80) {
        let mut recs = Vec::new();
        let (last, lost) = ring.read(after, &mut recs);
        assert_eq!(lost, 0, "the trace ring lost records");
        after = last;
        for r in recs {
            if !(r.out && matches!(r.kind(), "init" | "fragment" | "cookie-request")) {
                continue;
            }
            if inits.last().is_some_and(|p| r.at_ms < p + 300) {
                continue;
            }
            if inits.last().is_none_or(|p| r.at_ms > p + 2_500) {
                starts.push(inits.len());
            }
            inits.push(r.at_ms);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    ring.stop();
    assert!(
        joined_from.elapsed() < Duration::from_secs(115),
        "the tries were watched into the join session's rekey (120 s): {:?}",
        joined_from.elapsed()
    );
    let at: Vec<u64> = starts.iter().map(|&i| inits[i]).collect();
    eprintln!(
        "STEP 8 member tries at {:?} ms (INITs at {:?}), the hub's clock moved at {warped_at}",
        at, inits
    );
    assert!(at.len() >= 6, "six tries: {at:?}\n{}", w.where_all());
    assert!(
        at[0] < warped_at + 5_000,
        "the first try came {} ms after the hub's clock moved",
        at[0] - warped_at
    );
    // K5P §9.1's schedule against CN162's lines, which take the 0-25 % as 0: each wait
    // between tries may be up to a quarter longer, and the loop's timers late by a
    // little; each try's INITs at 0, 1 and 3 s of it.
    let vector = cn162_tries();
    assert!(vector.len() >= 6, "{vector:?}");
    assert_eq!(
        &vector[..6].iter().map(|v| v.0).collect::<Vec<_>>(),
        &[0, 6, 13, 22, 35, 48]
    );
    for (i, pair) in at.windows(2).take(5).enumerate() {
        let gap = pair[1] - pair[0];
        let (s0, g0) = vector[i];
        let s1 = vector[i + 1].0;
        let want = (s1 - s0) * 1_000;
        let wait = (s1 - g0) * 1_000;
        assert!(
            gap + 300 >= want && gap <= want + wait / 4 + 700,
            "try {} came {gap} ms after try {i}; CN162 says {want} ms (a wait of {wait} ms, up to a quarter more)",
            i + 1
        );
    }
    for (k, &i) in starts.iter().enumerate().take(5) {
        let next = starts.get(k + 1).copied().unwrap_or(inits.len());
        let rel: Vec<u64> = inits[i..next].iter().map(|t| t - inits[i]).collect();
        assert!(
            rel.len() == 3 && (700..=1_400).contains(&rel[1]) && (2_700..=3_400).contains(&rel[2]),
            "try {k}'s sends at {rel:?} ms of it (K5P §9.1: 0, 1 and 3 s)"
        );
    }

    // The add is signed in the wait: the signer co-signs, the hub applies it, the next
    // try is answered, the joiner fetches on the member session, checks, and runs;
    // `k5net join` ends saying so.
    publish_add(&w, &approved, "first");
    let (code, out) = join_ended(&w, joining, &shown, 120);
    let ended = Instant::now();
    assert_eq!(code, 0, "{out}\n{}", w.where_all());
    assert!(
        out.contains(&format!(
            "joined: this machine is a member of the network {}",
            hex::encode(&network)
        )),
        "{out}"
    );
    assert!(out.contains(&format!("join: CHECK CODE {mine}")), "{out}");
    assert!(w.joiner.ready());
    normal_after_join(&w, ended);
    assert_eq!(
        w.joiner.seen.lock().unwrap().try_forgets,
        0,
        "the hub was not forgotten: the session goes on"
    );
    let v = w.joiner.daemon().node_view().unwrap();
    assert!(
        v.admitted.contains_key(&hub_id),
        "the hub is in the roster the node gave"
    );
    assert!(!v.forgotten.contains(&hub_id));
    assert_eq!(v.counters.tries_as_member, 1);
    assert_eq!(
        w.joiner
            .daemon()
            .live()
            .map_or(0, |l| l.observer.node_counts().tries_as_member),
        1
    );
    // The hub gave the invite's principal an entry for the join session (its frames on it
    // found the joiner's path).
    let entries = w
        .hub
        .daemon()
        .live()
        .map_or(0, |l| l.observer.node_counts().join_entries);
    assert!(entries >= 1, "{entries}");
    // And the invite's end while the join session was up left the session to its own end
    // (interface v2.6).
    let held = w
        .hub
        .daemon()
        .live()
        .map_or(0, |l| l.observer.node_counts().invites_held_open);
    assert!(held >= 1, "{held}");

    // A second invite, withdrawn before anyone uses it: the hub ends it (code 7).
    let (second, id2) = make_invite(
        &w,
        "ABCDEFGHJK0123456789",
        b"spare",
        [198, 18, 0, 178],
        [0x20, 0x01, 0, 2, 0, 0, 0x40, 0x78, 0, 0, 0, 0, 0, 0, 0, 1],
        0x78,
    );
    let id2_hex = hex::encode(&id2);
    let inv2 = w.issuer.dir.join("second.bin");
    let code2 = w.issuer.dir.join("second.code");
    write_file(&inv2, &second.encode());
    write_file(&code2, b"ABCDEFGHJK0123456789");
    // A code that is not the invite's is refused before the node hears of it.
    let (code, _, err) = w.issuer.ctl(&[
        "invite",
        "issue",
        inv2.to_str().unwrap(),
        code_file.to_str().unwrap(),
    ]);
    assert_eq!(code, 1);
    assert!(err.contains("not this invite's"), "{err}");
    let (code, out, err) = w.issuer.ctl(&[
        "invite",
        "issue",
        inv2.to_str().unwrap(),
        code2.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{out}{err}");
    let hub4 = hex::encode(&w.hub.id[..4]);
    w.until("the hub holds the second invite", 20, |w| {
        w.issuer
            .status()
            .contains(&format!("invite {id2_hex}: hubs [{hub4} code 0]"))
    });
    let (code, out, err) = w.issuer.ctl(&["invite", "withdraw", &id2_hex]);
    assert_eq!(code, 0, "{out}{err}");
    w.until("the hub ended the second invite", 20, |w| {
        w.issuer.status().contains(&format!(
            "invite {id2_hex} (withdrawn): hubs [{hub4} code 7]"
        ))
    });
    w.end();
}

/// Control draft 90, through real daemons whose control threads tick only
/// at the node's `next_deadline`: a joiner every `J_HELLO` of which is lost resends it
/// each second and stops when 600 s of its clock have passed (`k5net join` ends saying
/// so, and no `J_HELLO` follows); a joiner whose first `J_HELLO` is lost resends it, and
/// the join goes on. Then control draft 91 (CN164): its join session cut right after
/// `J_DONE`, before the log came (the log's entries lost on the way, then the joiner's
/// tunnel down and up), the joiner reaches the hub as a member and the join completes.
/// And K5P §4.9: the add ended the invite with its session up, and the
/// joiner's join handshake given again at its tunnel's return makes no new join session.
#[test]
fn a_lost_hello_is_resent_a_silent_join_stops_and_a_join_cut_after_done_goes_on() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut w = World::with_hop();
    let network = w.network;
    for m in [&mut w.hub, &mut w.issuer, &mut w.signer, &mut w.joiner] {
        m.start(network);
    }
    w.until("the network runs, the signer caught up", 60, |w| {
        w.hub.ready()
            && w.issuer.ready()
            && w.signer.ready()
            && w.signer.status().contains("caught up: true")
            && w.issuer.established() >= 1
    });
    fn hop(w: &World) -> &Hop {
        w.hop.as_ref().expect("the hop")
    }

    // Never answered: every J_HELLO is lost on the hop.
    let (inv1, id1) = make_invite(
        &w,
        "0123456789ABCDEFGHJK",
        b"lost",
        [198, 18, 0, 179],
        [0x20, 0x01, 0, 2, 0, 0, 0x40, 0x79, 0, 0, 0, 0, 0, 0, 0, 1],
        0x79,
    );
    issue(&w, &inv1, id1, "0123456789ABCDEFGHJK", "lost");
    hop(&w).set(LOSE_JOINERS_BIG);
    let (j1, shown1) = w.joiner.join_behind(&line_of(&w, "0123456789ABCDEFGHJK"));
    w.until("J_HELLO sent and resent, every one lost", 30, |w| {
        w.joiner.seen.lock().unwrap().hellos >= 3 && hop(w).lost() >= 3
    });
    assert!(
        w.joiner
            .status()
            .contains("J_HELLO sent, waiting for the issuer"),
        "{}",
        w.joiner.status()
    );
    // 600 s of the joiner's clock pass: the join stops at its next second.
    w.joiner.warp.store(600_000, Ordering::SeqCst);
    w.until("the join stopped at 600 s", 20, |w| {
        w.joiner.daemon().node_view().is_some_and(|v| {
            v.alarms
                .iter()
                .any(|a| a.contains("no answer in 600 seconds"))
        })
    });
    let hellos = w.joiner.seen.lock().unwrap().hellos;
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        w.joiner.seen.lock().unwrap().hellos,
        hellos,
        "no J_HELLO after the stop"
    );
    let (code, out) = join_ended(&w, j1, &shown1, 20);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("no answer in 600 seconds"), "{out}");

    // The first J_HELLO lost: resent a second later, and the join goes on.
    let (inv2, id2) = make_invite(
        &w,
        "ABCDEFGHJK0123456789",
        b"found",
        [198, 18, 0, 180],
        [0x20, 0x01, 0, 2, 0, 0, 0x40, 0x80, 0, 0, 0, 0, 0, 0, 0, 1],
        0x80,
    );
    let id2_hex = issue(&w, &inv2, id2, "ABCDEFGHJK0123456789", "found");
    let (hellos, lost) = (w.joiner.seen.lock().unwrap().hellos, hop(&w).lost());
    hop(&w).set(LOSE_FIRST_BURST);
    let (j2, shown2) = w.joiner.join_behind(&line_of(&w, "ABCDEFGHJK0123456789"));
    let (_, approved) = compare_and_decide(&w, &shown2, &id2_hex, &inv2, "found");
    assert!(hop(&w).lost() > lost, "the first J_HELLO was lost");
    assert!(
        w.joiner.seen.lock().unwrap().hellos >= hellos + 2,
        "J_HELLO resent"
    );

    // The add signed; the log's entries lost on the way after J_DONE.
    hop(&w).set(LOSE_HUBS_BIG);
    publish_add(&w, &approved, "found");
    w.until("J_DONE at the joiner", 60, |w| {
        w.joiner.status().contains("; join: added at epoch")
    });
    let ended_open = w
        .hub
        .daemon()
        .live()
        .map_or(0, |l| l.observer.node_counts().invites_ended_open);
    assert!(ended_open >= 1, "k5-p told at InviteOver: {ended_open}");
    let entries = w
        .hub
        .daemon()
        .live()
        .map_or(0, |l| l.observer.node_counts().join_entries);
    // The join session cut: the joiner's tunnel down (each session told down to its
    // node) and up again.
    let (c, out, err) = w.joiner.ctl(&["down"]);
    assert_eq!(c, 0, "{out}{err}");
    hop(&w).set(PASS);
    let (c, out, err) = w.joiner.ctl(&["up"]);
    assert_eq!(c, 0, "{out}{err}");
    let (code, out) = join_ended(&w, j2, &shown2, 120);
    let ended = Instant::now();
    assert_eq!(code, 0, "{out}\n{}", w.where_all());
    assert!(out.contains("joined: this machine is a member"), "{out}");
    assert!(w.joiner.ready());
    normal_after_join(&w, ended);
    {
        let seen = w.joiner.seen.lock().unwrap();
        // The daemon gave the node a tick only at the deadline it named.
        assert!(seen.ticks > 0);
        assert_eq!(seen.early_ticks, 0, "a tick before the node's deadline");
    }
    // The join handshake given again at the tunnel's return found the invite ended: the
    // hub made no new join session.
    assert_eq!(
        w.hub
            .daemon()
            .live()
            .map_or(0, |l| l.observer.node_counts().join_entries),
        entries,
        "no join session after the invite ended"
    );
    w.end();
}

/// `invite issue`'s checks at the daemon, before the node hears of anything: the invite's
/// form, its network, a code file that others may read, a code that is not the invite's.
#[test]
fn invite_issue_refuses_before_the_node_is_told() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let network = [7u8; 32];
    let (mut m, _) = Machine::new("solo", Role::Member, "198.19.0.40:4000".parse().unwrap());
    // The daemon reads the invite's files inside its state directory (the service's
    // sandbox hides /home and /tmp); one outside is refused first, with that reason.
    let dir = m.dir.join("desk");
    std::fs::create_dir_all(&dir).unwrap();
    let elsewhere = scratch("codefile");
    m.inner = Ipv4Addr::new(198, 18, 0, 40);
    m.start(network);
    let issue = |m: &Machine, inv: &Path, code: &Path| {
        let (code, out, err) = m.ctl(&[
            "invite",
            "issue",
            inv.to_str().unwrap(),
            code.to_str().unwrap(),
        ]);
        assert_eq!(code, 1, "{out}{err}");
        err
    };
    let code = dir.join("code");
    write_file(&code, b"0123456789ABCDEFGHJK");
    let far = elsewhere.join("code");
    write_file(&far, b"0123456789ABCDEFGHJK");
    let err = issue(&m, &far, &code);
    assert!(err.contains(k5net_daemon::tools::STATE_DIR_ONLY), "{err}");
    let err = issue(&m, &code, &far);
    assert!(err.contains(k5net_daemon::tools::STATE_DIR_ONLY), "{err}");
    // Not an invite.
    let junk = dir.join("junk");
    write_file(&junk, &[0x13; 100]);
    assert!(issue(&m, &junk, &code).contains("not an invite"));
    // An invite in form (the daemon does not check its signatures: the hubs do), first
    // of another network, then of this one.
    let invite = |network_id: [u8; 32], name: &str| {
        let inv = Invite {
            network_id,
            invite_id: [0x55; 8],
            psk_commit: [0x66; 32],
            name: [0x61; 32],
            role: 2,
            v4: [198, 18, 0, 99],
            v6: [0x20, 0x01, 0, 2, 0, 0, 0x40, 0x99, 0, 0, 0, 0, 0, 0, 0, 1],
            life: 600,
            epoch: 0,
            nonce: [1; 16],
            issuer: m.id,
            approval: (0, [0; 64]),
            signer_sig: Box::new([0; 3373]),
        };
        let path = dir.join(name);
        write_file(&path, &inv.encode());
        path
    };
    let other = invite([8; 32], "other");
    assert!(issue(&m, &other, &code).contains("another network"));
    let ours = invite(network, "ours");
    // The code file is its owner's alone, or it is refused.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&code, std::fs::Permissions::from_mode(0o640)).unwrap();
    let err = issue(&m, &ours, &code);
    assert!(err.contains("readable by its owner only"), "{err}");
    // Its own, and a code; but not this invite's.
    std::fs::set_permissions(&code, std::fs::Permissions::from_mode(0o600)).unwrap();
    let err = issue(&m, &ours, &code);
    assert!(err.contains("not this invite's"), "{err}");
    // And a file that holds no code.
    let bad = dir.join("bad");
    write_file(&bad, b"not a code at all");
    assert!(issue(&m, &ours, &bad).contains("not a join code"));
    assert!(
        !m.told()
            .iter()
            .any(|t| t.starts_with("check-key") || t.starts_with("issue-invite")),
        "{:?}",
        m.told()
    );
    m.stop();
    let _ = std::fs::remove_dir_all(&m.dir);
    let _ = std::fs::remove_dir_all(&elsewhere);
}

/// A joiner whose node takes no heartbeat on its join session (each is kept from it
/// here), so its node never ends that session itself: when its join is over (control
/// §9.2 step 7, `Ready`), the daemon ends the join session and drops the invite's
/// principal at once, rather than leaving both to the session's `REJECT_AFTER`; the
/// joiner's first heartbeat comes on a member's session.
#[test]
fn a_joiner_drops_its_join_principal_when_its_join_is_over() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut w = World::new();
    let network = w.network;
    w.joiner.seen.lock().unwrap().drop_join_beats = true;
    for m in [&mut w.hub, &mut w.issuer, &mut w.signer, &mut w.joiner] {
        m.start(network);
    }
    w.until("the network runs, the signer caught up", 60, |w| {
        w.hub.ready()
            && w.issuer.ready()
            && w.signer.ready()
            && w.signer.status().contains("caught up: true")
    });
    let code = "0123456789ABCDEFGHJK";
    let (invite, id) = make_invite(
        &w,
        code,
        b"dropper",
        [198, 18, 0, 181],
        [0x20, 0x01, 0, 2, 0, 0, 0x40, 0x81, 0, 0, 0, 0, 0, 0, 0, 1],
        0x81,
    );
    let id_hex = issue(&w, &invite, id, code, "dropper");
    let (joining, shown) = w.joiner.join_behind(&line_of(&w, code));
    let (_, approved) = compare_and_decide(&w, &shown, &id_hex, &invite, "dropper");
    publish_add(&w, &approved, "dropper");
    let (c, out) = join_ended(&w, joining, &shown, 120);
    assert_eq!(c, 0, "{out}\n{}", w.where_all());
    assert!(out.contains("joined: this machine is a member"), "{out}");
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&id);
    w.until("the joiner dropped the invite's principal", 10, |w| {
        w.joiner
            .daemon()
            .live()
            .is_some_and(|l| !l.observer.has_peer(&principal))
    });
    // Its node holds no join any more, and its first heartbeat came on a member's
    // session.
    w.until("the joiner's first heartbeat", 90, |w| {
        w.joiner.status().contains("Fresh by a heartbeat")
    });
    assert!(
        !w.joiner.status().contains("; join:"),
        "{}",
        w.joiner.status()
    );
    w.end();
}
