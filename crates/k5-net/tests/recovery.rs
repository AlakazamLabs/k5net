//! Unattended recovery, end to end (no person needs to be present to bring a
//! machine back after a restart or a power loss), with WHOLE daemons: each machine is a
//! `Daemon` with its control plane (the real `k5node::Node` on its control thread), its
//! lanes on threads of their own, a stand-in interface with a stand-in kernel behind it,
//! real UDP on loopback, and a state directory it keeps across its own restarts.
//!
//! **The network** is made here, as an operator makes one: each machine makes its device
//! key on its own disk (`k5net key`'s `make_signing_key`: interface v2.5) and its key file
//! with that key's `peer_id`; entry 0 (a birth, change `0x00`) lists two hubs, the members
//! alpha and bravo (role 1 and 2: direct lease 86,400 s, relayed 604,800 s) and the
//! signer's machine, with those keys, and is approved by every token it lists and
//! co-signed by the signer key it lists (the vectors' active signer). The tokens are
//! Ed25519 keys of this test alone. Entry 0's header, policy and leases are the
//! reference's (`vectors/control/ref/tier1/cv1.json`).
//!
//! **The test signer** is the signer's machine: a daemon whose node is the real one, with
//! a voice beside it that signs a heartbeat on its own schedule (every `every_ms`, at
//! signer time `base + its clock's seconds`) and sends it to each hub it has a session
//! with. As every machine does with the newest heartbeat it holds (Control §6.1), it
//! hands the newest it signed to each new session with a hub, silent or not: a heartbeat
//! sent on a session that a crossing handshake then erased is made good at once.
//! It goes silent when told, BEFORE the event a scenario is about; nothing
//! the test does after a restart reaches it.
//!
//! **The direct path between the members is blocked** (each sends what it would send to
//! the other to a socket nobody reads), so the members' data goes through a hub. A
//! packet from alpha's kernel to bravo's every 100 ms; "data again" means one sent after
//! the restart reached bravo's kernel.
//!
//! **A restart** is the daemon taken down and made again on the same state directory
//! and port. Clean: its control thread told `Shutdown` first. A crash: the control thread
//! stopped without it (`Handle`'s drop), so the node writes nothing more; the files are
//! as it last wrote them.
//!
//! **The clock** is the daemons' own: the process's continuous clock (`clock::Clock`),
//! which every daemon of the process reads. Each scenario prints a `RECOVERY` line with
//! what brought the machine back and how long it took on that clock, and asserts that
//! nothing but time passed after the restart (or, where a scenario's event is a hub's
//! return, nothing but that).
//!
//! **What bounds a hub's restart today (relay draft 10).** A member learns that a hub
//! restarted only by K5P's `DEAD_AFTER`: 15 s after the first non-empty packet it sent on
//! its session with the hub that nothing answered (a path probe counts as empty, K5P §5).
//! What it sends there first is relay §3's re-open: its relayed path through the hub,
//! Validated until the restart and dead with the hub's table, goes to Probing, and in
//! that step the member sends `RELAY_OPEN` on its old session (§3's third case; before
//! draft 10, 10 s after that). So each member's new session comes at about (its relayed
//! path found dead) + 15 s, and the member that comes second opens the pair again in the
//! step its session comes up (`after_gap`), which the hub grants to both. Each
//! member finds its relayed path dead in about 2 s: a session has traffic if an IP packet
//! was sent **or received** on it (Paths §6), so the member that only receives (B here)
//! probes its path in use once a second, as the sender does (job 32; before, only its
//! 5-second measurement found it, in up to about 6 s).
//!
//! **The result (job 32).** Data through the hub after a hub's restart: 27.1 to 28.0 s
//! on Linux (four runs) and 27.9 s on macOS (three runs); job 31 had 31.1 s. After the
//! power cut, where A, restarted, also makes a new session with B through the hub: 28.5
//! to 29.7 s on Linux (four runs; the slowest 29.71 s) and 28.7 to 29.0 s on macOS (three
//! runs). **The target, 30 s, is met in every measured run.** These two scenarios assert
//! **35 s**: that is a guard against a flake on a loaded host, not the target. Those
//! runs were under relay draft 9, whose 10 s in Probing came before `DEAD_AFTER`'s 15 s;
//! draft 10 sends the open at once (job 37: the members' new sessions with a restarted
//! hub 17.0 to 21.0 s after its restart, `hub_after_hub`). The member that restarted is
//! back within seconds in every scenario but the one without its pair key for a hub that
//! is the refresher.
//!
//! **What a hub enforces** (`spec/k5net-policy-v1.md` §5) is tested on the same network at
//! the end of this file: a hub's rules, a suspension and a removal at the hubs, said in
//! place of the hubs' nodes (`Said`), since this network has no signer's role to sign
//! them.
//!
//! The scenarios run one at a time (they share loopback ports and the process clock).

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;
/// The reference's records, read with k5-net-relay's test reader (std only).
#[path = "../../k5-net-relay/tests/common/mod.rs"]
mod json;

use std::collections::BTreeSet;
use std::io::{self, IoSlice};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::objects::Heartbeat;
use k5control::sig::{HybridSecret, Rnd};
use k5control::state::{Hub, HybridPublic, Rule, State};
use k5net_daemon::clock::Clock;
use k5net_daemon::config::{self, Config};
use k5net_daemon::daemon::{Daemon, Device, Opened};
use k5net_daemon::keyfile;
use k5net_daemon::node::run;
use k5net_daemon::node::{
    ControlNode, Effect, FileId, FreshBytes, Input, Key, KeyKind, Lease, Now, PeerId, PeerRecord,
    PolicyMember, Rule as NodeRule,
};
use k5net_daemon::{hex, tap};
use k5net_io::{GroConfig, PacketSink, PacketSource, VNET_HDR_LEN};
use k5node::Counts;
use k5node::files::{self, Top};
use k5p_crypto::{Provider, RustCrypto};

const P: RustCrypto = RustCrypto;
const HEARTBEAT: u8 = 0x13;
/// The bound the hub-restart and power-cut scenarios assert, in seconds: the target is
/// 30 s (met in every measured run, see the header); the 5 s above it guard against a
/// flake on a loaded host.
const RECOVERY_GUARD_S: u64 = 35;
/// What marks the test's own packets.
const TAG: &[u8; 8] = b"k5-recov";

/// One scenario at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn now_ms() -> u64 {
    Clock::process().now_ms()
}

fn short(id: &PeerId) -> String {
    hex::encode(&id[..4])
}

/// A body's name in the records: the first 8 bytes of its hash.
fn hash8(b: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out.copy_from_slice(&P.hash(&[b])[..8]);
    out
}

// ---------------------------------------------------------------------------------------
// The stand-in interface and kernel (as tests/daemon.rs has them).

struct MemQueue(UnixDatagram);

impl PacketSource for MemQueue {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl PacketSink for MemQueue {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let b: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        self.0.send(&b)
    }
}

impl AsFd for MemQueue {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

struct MemDevice {
    kernel_ends: Arc<Mutex<Vec<UnixDatagram>>>,
}

impl Device for MemDevice {
    type Queue = MemQueue;

    fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<MemQueue>> {
        let mut queues = Vec::new();
        let mut ends = self.kernel_ends.lock().unwrap();
        ends.clear();
        for _ in 0..lanes {
            let (d, k) = UnixDatagram::pair()?;
            d.set_nonblocking(true)?;
            k.set_nonblocking(true)?;
            queues.push(MemQueue(d));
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

/// The stand-in kernel: answers echo requests, keeps the sequence number and arrival of
/// each of the test's packets, and sends what the test hands it.
struct Kernel {
    ends: Arc<Mutex<Vec<UnixDatagram>>>,
    got: Arc<Mutex<Vec<(u32, u64)>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Kernel {
    fn start(ends: Arc<Mutex<Vec<UnixDatagram>>>) -> Kernel {
        let got = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (e2, g2, s2) = (ends.clone(), got.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut buf = vec![0u8; 70000];
            while !s2.load(Ordering::Relaxed) {
                let mut any = false;
                {
                    let ends = e2.lock().unwrap();
                    for k in ends.iter() {
                        while let Ok(n) = k.recv(&mut buf) {
                            any = true;
                            let pkt = &buf[VNET_HDR_LEN..n];
                            if let Some(reply) = tap::answer(pkt) {
                                let mut w = vec![0u8; VNET_HDR_LEN];
                                w.extend_from_slice(&reply);
                                let _ = k.send(&w);
                            } else if pkt.len() >= 28 + 12 && &pkt[28..36] == TAG {
                                let seq = u32::from_be_bytes(pkt[36..40].try_into().unwrap());
                                g2.lock().unwrap().push((seq, now_ms()));
                            }
                        }
                    }
                }
                if !any {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        });
        Kernel {
            ends,
            got,
            stop,
            thread: Some(thread),
        }
    }

    fn send(&self, pkt: &[u8]) {
        let mut w = vec![0u8; VNET_HDR_LEN];
        w.extend_from_slice(pkt);
        let ends = self.ends.lock().unwrap();
        if let Some(e) = ends.first() {
            let _ = e.send(&w);
        }
    }
}

impl Drop for Kernel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

/// A UDP packet with good checksums from `src` to `dst`, carrying the tag and `seq`.
fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, seq: u32) -> Vec<u8> {
    use k5net_io::csum;
    let mut payload = TAG.to_vec();
    payload.extend_from_slice(&seq.to_be_bytes());
    payload.resize(100, 0x5A);
    let (src, dst) = (src.octets(), dst.octets());
    let len = 28 + payload.len();
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let c = csum::finish(csum::add(0, &p[..20]));
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&5001u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(&payload);
    let s = csum::add(csum::pseudo(&src, &dst, 17, 8 + payload.len()), &p[20..]);
    let c = csum::finish(s);
    p[26..28].copy_from_slice(&c.to_be_bytes());
    p
}

// ---------------------------------------------------------------------------------------
// What each node did: every input, with the node's answer, its counts and its time.

#[derive(Clone, Debug, PartialEq, Eq)]
enum In {
    Start,
    SessionUp(PeerId),
    SessionDown(PeerId),
    /// A heartbeat frame: who handed it, its hash, and its `issued` (0 if it does not
    /// decode).
    Beat(PeerId, [u8; 8], u64),
    Written(FileId),
    Other,
}

#[derive(Clone, Debug)]
struct Rec {
    ms: u64,
    input: In,
    /// The `Admit` lines and the files written.
    effects: Vec<String>,
    counts: Counts,
    /// (`top`, `est`) after the input.
    time: (Option<u64>, Option<u64>),
}

type Seen = Arc<Mutex<Vec<Rec>>>;

/// The real node, watched.
struct Watched {
    node: k5node::Node,
    seen: Seen,
    over: Over,
}

/// What a test says at one machine in place of its node (the hub tests of policy §5):
/// the access rules its working state gives, and effects carried out as if the node had
/// given them. The working state's changes that these stand for (a rule removed, a
/// member suspended or removed) come to a real node only in signed roster entries and
/// notices, which this test network has no signer's role to make (the readiness list's
/// C1); what the daemon does with them is what is tested.
#[derive(Default)]
struct Said {
    /// While set, every `Policy` the node gives is carried out with these rules.
    rules: Option<Vec<NodeRule>>,
    /// Carried out at the node's next turn, after what it gives itself.
    queue: Vec<Effect>,
    /// The node's own last `Policy`.
    policy: Option<(Vec<NodeRule>, Vec<PolicyMember>)>,
    /// The node's own last `Admit` of each peer: its record, suspended, lease.
    admits: std::collections::HashMap<PeerId, (PeerRecord, bool, Lease)>,
    /// When the queue was last handed to the daemon to carry out (the daemons' clock,
    /// read then).
    applied: Option<u64>,
}

type Over = Arc<Mutex<Said>>;

impl Watched {
    fn of(i: &Input<'_>) -> In {
        match i {
            Input::Start { .. } => In::Start,
            Input::SessionUp { peer, .. } => In::SessionUp(*peer),
            Input::SessionDown { peer, .. } => In::SessionDown(*peer),
            Input::Frame {
                peer, ctype, body, ..
            } if *ctype == HEARTBEAT => In::Beat(
                *peer,
                hash8(body),
                Heartbeat::decode(body).map_or(0, |h| h.issued),
            ),
            Input::Written { file, .. } => In::Written(*file),
            _ => In::Other,
        }
    }
}

impl ControlNode for Watched {
    fn handle<Q: Provider>(&mut self, p: &Q, now: Now, input: Input<'_>) -> Vec<Effect> {
        let what = Self::of(&input);
        let mut effects = self.node.handle(p, now, input);
        {
            let mut o = self.over.lock().unwrap();
            for e in &mut effects {
                match e {
                    Effect::Policy { rules, members } => {
                        o.policy = Some((rules.clone(), members.clone()));
                        if let Some(r) = &o.rules {
                            rules.clone_from(r);
                        }
                    }
                    Effect::Admit {
                        peer,
                        record,
                        suspended,
                        data,
                    } => {
                        o.admits.insert(*peer, (record.clone(), *suspended, *data));
                    }
                    _ => {}
                }
            }
            if !o.queue.is_empty() {
                effects.append(&mut o.queue);
                // The clock now, not `now.ms`: the control thread may have read `now`
                // before it waited for this input, up to a second before the test asked.
                o.applied = Some(now_ms());
            }
        }
        let lines = effects
            .iter()
            .filter_map(|e| match e {
                Effect::Admit { .. } => Some(run::describe_effect(e, None)),
                Effect::Write { file, .. } => Some(format!("write {}", file.name())),
                Effect::Send { peer, ctype, .. } => {
                    Some(format!("send {ctype:#04x} to {}", hex::encode(peer)))
                }
                _ => None,
            })
            .collect();
        self.seen.lock().unwrap().push(Rec {
            ms: now.ms,
            input: what,
            effects: lines,
            counts: self.node.counts(),
            time: self.node.time(),
        });
        effects
    }

    fn next_deadline(&self) -> Option<u64> {
        if self.over.lock().unwrap().queue.is_empty() {
            self.node.next_deadline()
        } else {
            Some(0)
        }
    }

    fn sign<Q: Provider>(
        &mut self,
        p: &Q,
        now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        self.node.sign(p, now, key, fresh)
    }
}

/// The system's generator, for the signatures the test makes.
struct Os;

impl k5control::sig::FreshBytes for Os {
    fn fill(&mut self, out: &mut [u8; 32]) {
        k5net_daemon::random::os_random(out).unwrap();
    }
}

/// The active signer key (the vectors' `signer_active`, seed 24 repeated): entry 0 lists
/// it, and the test signer signs with it.
fn signer_key() -> HybridSecret {
    HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair")
}

/// The heartbeat the active signer key signs at `issued`, naming entry 0.
fn heartbeat(network: [u8; 32], issued: u64) -> Vec<u8> {
    let mut beat = Heartbeat {
        network_id: network,
        signer_gen: 1,
        issued,
        epoch: 0,
        head: network,
        sig: Box::new([0; 3373]),
    };
    beat.sig = signer_key()
        .sign(b"k5r heartbeat", &beat.signed_part(), Rnd::fresh(&mut Os))
        .expect("signs");
    beat.encode()
}

/// The test signer's schedule, shared with the test.
struct Voice {
    network: [u8; 32],
    /// Signer time at the clock's 0.
    base: u64,
    /// One heartbeat every this many ms while it speaks.
    every_ms: u64,
    /// Silent while set.
    silent: AtomicBool,
    /// Every heartbeat it signed: (when, `issued`, hash).
    issued: Mutex<Vec<(u64, u64, [u8; 8])>>,
    /// The newest heartbeat it signed, which the signer's machine holds (Control §6.1, as
    /// if saved: it outlives the machine's restarts) and hands to each new session with a
    /// hub, silent or not.
    newest: Mutex<Option<Vec<u8>>>,
}

impl Voice {
    fn last(&self) -> Option<(u64, u64, [u8; 8])> {
        self.issued.lock().unwrap().last().copied()
    }

    fn count(&self) -> usize {
        self.issued.lock().unwrap().len()
    }
}

/// The signer's machine: the real node, and the voice beside it.
struct TestSigner {
    inner: Watched,
    hubs: Vec<PeerId>,
    /// The sessions with hubs that are up: (hub, session).
    up: BTreeSet<(PeerId, u32)>,
    voice: Arc<Voice>,
    key: HybridSecret,
    now: u64,
}

impl ControlNode for TestSigner {
    fn handle<Q: Provider>(&mut self, p: &Q, now: Now, input: Input<'_>) -> Vec<Effect> {
        self.now = now.ms;
        match &input {
            Input::SessionUp { peer, session, .. } if self.hubs.contains(peer) => {
                self.up.insert((*peer, *session));
            }
            Input::SessionDown { peer, session } if self.hubs.contains(peer) => {
                self.up.remove(&(*peer, *session));
            }
            _ => {}
        }
        // Control §6.1 (L418): the newest heartbeat a machine holds goes to each new
        // session. The node never holds the voice's own, so the voice hands it over.
        let new_hub = match &input {
            Input::SessionUp { peer, .. } if self.hubs.contains(peer) => Some(*peer),
            _ => None,
        };
        let mut out = self.inner.handle(p, now, input);
        if let Some(hub) = new_hub
            && let Some(body) = self.voice.newest.lock().unwrap().clone()
        {
            out.push(Effect::Send {
                peer: hub,
                ctype: HEARTBEAT,
                body,
            });
        }
        let due = match self.voice.last() {
            Some((at, _, _)) => now.ms >= at + self.voice.every_ms,
            None => true,
        };
        if due && !self.up.is_empty() && !self.voice.silent.load(Ordering::SeqCst) {
            let last = self.voice.last().map_or(0, |(_, i, _)| i);
            let issued = (self.voice.base + now.ms / 1000).max(last + 1);
            let mut beat = Heartbeat {
                network_id: self.voice.network,
                signer_gen: 1,
                issued,
                epoch: 0,
                head: self.voice.network,
                sig: Box::new([0; 3373]),
            };
            beat.sig = self
                .key
                .sign(b"k5r heartbeat", &beat.signed_part(), Rnd::fresh(&mut Os))
                .expect("signs");
            let body = beat.encode();
            self.voice
                .issued
                .lock()
                .unwrap()
                .push((now.ms, issued, hash8(&body)));
            *self.voice.newest.lock().unwrap() = Some(body.clone());
            let hubs: BTreeSet<PeerId> = self.up.iter().map(|(h, _)| *h).collect();
            for hub in &hubs {
                out.push(Effect::Send {
                    peer: *hub,
                    ctype: HEARTBEAT,
                    body: body.clone(),
                });
            }
        }
        out
    }

    fn next_deadline(&self) -> Option<u64> {
        // The voice keeps its own time: the loop wakes it at least every 200 ms.
        let mine = self.now + 200;
        Some(self.inner.next_deadline().map_or(mine, |d| d.min(mine)))
    }

    fn sign<Q: Provider>(
        &mut self,
        p: &Q,
        now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        self.inner.sign(p, now, key, fresh)
    }
}

// ---------------------------------------------------------------------------------------
// The machines and the network.

/// A machine's public keys, as it made them on its own disk.
struct Made {
    id: PeerId,
    device: HybridPublic,
    s: [u8; 32],
    ek: Box<[u8; 1184]>,
}

fn scratch(name: &str) -> PathBuf {
    let mut n = [0u8; 6];
    k5net_daemon::random::os_random(&mut n).unwrap();
    std::env::temp_dir().join(format!("k5rec-{name}-{}", hex::encode(&n)))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Hub,
    Member,
    Signer,
}

struct Up {
    daemon: Daemon<MemDevice>,
    kernel: Kernel,
}

struct Machine {
    name: &'static str,
    kind: Kind,
    dir: PathBuf,
    id: PeerId,
    real: SocketAddr,
    virt: SocketAddr,
    inner: Ipv4Addr,
    map: Vec<(SocketAddr, SocketAddr)>,
    seen: Seen,
    /// What the test says in place of the node, across restarts.
    over: Over,
    up: Option<Up>,
    /// When each start's daemon was up.
    starts: Vec<u64>,
}

impl Machine {
    /// A machine's disk with its keys made on it (interface v2.5), and its port.
    fn new(name: &'static str, kind: Kind, virt: SocketAddr) -> (Machine, Made) {
        let dir = scratch(name);
        let keys = dir.join("keys");
        run::make_signing_key(&keys, KeyKind::Device).unwrap();
        let public = run::signing_public(&P, &keys, KeyKind::Device).unwrap();
        let device = HybridPublic {
            ed: public[..32].try_into().unwrap(),
            mldsa: Box::new(public[32..].try_into().unwrap()),
        };
        let id = run::device_peer_id(&P, &keys).unwrap();
        assert_eq!(id, k5control::state::peer_id(&P, &device));
        let key = keyfile::load_or_create_as(&dir, id).unwrap();
        let made = Made {
            id,
            device,
            s: key.static_public(&P),
            ek: Box::new(key.kem(&P).ek),
        };
        let m = Machine {
            name,
            kind,
            dir,
            id,
            real: common::free_ports(1),
            virt,
            inner: Ipv4Addr::UNSPECIFIED,
            map: Vec::new(),
            seen: Arc::default(),
            over: Arc::default(),
            up: None,
            starts: Vec::new(),
        };
        (m, made)
    }

    fn config(&self, network: [u8; 32]) -> Config {
        let text = format!(
            "network-id {}\naddress {}\nmesh 198.18.0.0/24\nlisten {}\nmtu 1400\nrole {}\n\
             state-dir {}\nsocket {}\nlog info\n",
            hex::encode(&network),
            self.inner,
            self.real,
            if self.kind == Kind::Hub {
                "hub"
            } else {
                "member"
            },
            self.dir.display(),
            self.dir.join("run").join("k5net.sock").display(),
        );
        let mut cfg = config::parse_bytes(text.as_bytes()).expect("the configuration");
        cfg.address_map = self.map.clone();
        cfg
    }

    /// The node's files at the network's first start: the state after entry 0, and
    /// `top` and `est` (with the heartbeat `Top` holds, if any).
    fn disk(&self, state: &[u8], top: u64, beat: Option<Vec<u8>>) {
        let write = |f: FileId, b: Vec<u8>| std::fs::write(self.dir.join(f.name()), b).unwrap();
        write(FileId::State, state.to_vec());
        write(
            FileId::Top,
            files::top(
                &P,
                &Top {
                    top,
                    heartbeat: beat,
                },
            ),
        );
        write(FileId::Est, files::est(&P, top));
    }

    fn running(&self) -> bool {
        self.up.is_some()
    }

    /// The daemon made and brought up on this machine's disk.
    fn start(&mut self, network: [u8; 32], signer: Option<(&[PeerId], &Arc<Voice>)>) {
        assert!(self.up.is_none(), "{} is already up", self.name);
        let cfg = self.config(network);
        let key = keyfile::load_or_create_as(&self.dir, self.id).unwrap();
        let ends = Arc::new(Mutex::new(Vec::new()));
        let device = MemDevice {
            kernel_ends: ends.clone(),
        };
        let watched = Watched {
            node: k5node::Node::new(),
            seen: Arc::clone(&self.seen),
            over: Arc::clone(&self.over),
        };
        let mut daemon = match signer {
            Some((hubs, voice)) => Daemon::with_control(
                cfg,
                key,
                self.id,
                Vec::new(),
                device,
                TestSigner {
                    inner: watched,
                    hubs: hubs.to_vec(),
                    up: BTreeSet::new(),
                    voice: Arc::clone(voice),
                    key: signer_key(),
                    now: now_ms(),
                },
                false,
            ),
            None => Daemon::with_control(cfg, key, self.id, Vec::new(), device, watched, false),
        }
        .unwrap_or_else(|e| panic!("{}: the daemon: {e}", self.name));
        daemon
            .up()
            .unwrap_or_else(|e| panic!("{}: up: {e}", self.name));
        self.starts.push(now_ms());
        self.up = Some(Up {
            daemon,
            kernel: Kernel::start(ends),
        });
    }

    /// Taken down. `clean`: the node told `Shutdown` first (and what it writes in answer
    /// waited for); otherwise a crash: the control thread stopped without it.
    fn stop(&mut self, clean: bool) {
        let mut up = self.up.take().expect("running");
        if clean {
            up.daemon.shutdown_control();
        }
        let report = up.daemon.down().expect("it was up");
        assert!(
            report.left.is_empty(),
            "{}: left after down: {:?}",
            self.name,
            report.left
        );
        drop(up);
    }

    fn since(&self, t: u64) -> Vec<Rec> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.ms >= t)
            .cloned()
            .collect()
    }

    /// The last record of the current start.
    fn last(&self) -> Option<Rec> {
        self.seen.lock().unwrap().last().cloned()
    }

    /// When this node first admitted `peer` with both leases, at or after `t`.
    fn leased_since(&self, peer: &PeerId, t: u64) -> Option<u64> {
        let want = format!("admit peer={}", hex::encode(peer));
        self.since(t).iter().find_map(|r| {
            r.effects
                .iter()
                .any(|e| e.starts_with(&want) && e.contains("direct=true relayed=true"))
                .then_some(r.ms)
        })
    }

    /// Whether this node holds a lease for `peer` now: the last `Admit` of it says so.
    fn leased_now(&self, peer: &PeerId) -> bool {
        let want = format!("admit peer={}", hex::encode(peer));
        self.seen
            .lock()
            .unwrap()
            .iter()
            .rev()
            .flat_map(|r| r.effects.iter().rev())
            .find(|e| e.starts_with(&want))
            .is_some_and(|e| e.contains("direct=true relayed=true"))
    }

    /// When this node was first told a session with `peer` is up, at or after `t`.
    fn session_since(&self, peer: &PeerId, t: u64) -> Option<u64> {
        self.since(t)
            .iter()
            .find_map(|r| (r.input == In::SessionUp(*peer)).then_some(r.ms))
    }

    /// This node's sessions with `peer` told up and down at or after `t`, as
    /// `+ms`/`-ms` from `t`.
    fn timeline(&self, peer: &PeerId, t: u64) -> String {
        self.since(t)
            .iter()
            .filter_map(|r| match r.input {
                In::SessionUp(p) if &p == peer => Some(format!("+{}", r.ms - t)),
                In::SessionDown(p) if &p == peer => Some(format!("-{}", r.ms - t)),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The heartbeats handed to this node at or after `t`: (when, by whom, hash, `issued`).
    fn beats_since(&self, t: u64) -> Vec<(u64, PeerId, [u8; 8], u64)> {
        self.since(t)
            .iter()
            .filter_map(|r| match r.input {
                In::Beat(peer, h, issued) => Some((r.ms, peer, h, issued)),
                _ => None,
            })
            .collect()
    }

    /// The data loop's view of its paths to `peers`, and a few of its counters.
    fn diag(&self, peers: &[PeerId]) -> String {
        let Some(live) = self.up.as_ref().and_then(|u| u.daemon.live()) else {
            return "down".into();
        };
        let o = &live.observer;
        let mut s = String::new();
        for p in peers {
            let paths: Vec<String> = o
                .paths_of(p, now_ms())
                .iter()
                .map(|v| format!("{:?}/{:?}/{:?}", v.table, v.via, v.state))
                .collect();
            s.push_str(&format!("paths to {}: {paths:?}; ", short(p)));
        }
        let st = o.stats();
        let (relay, _) = o.relay_counts();
        s.push_str(&format!(
            "established {} out_init {} relay frames out {} refused {} member_in {}; control \
             frames waited {} send_failed_control {}",
            st.established,
            st.out_init,
            relay.frames_out,
            relay.frames_refused,
            relay.member_in,
            st.control_waited,
            st.send_failed_control
        ));
        s
    }

    fn est_on_disk(&self) -> u64 {
        files::read_est(
            &P,
            &std::fs::read(self.dir.join(FileId::Est.name())).unwrap(),
        )
        .expect("the est file")
    }
}

/// Two hubs, the members A (alpha) and B (bravo), and the signer's machine S, with the
/// network made over their keys.
struct World {
    hubs: [Machine; 2],
    a: Machine,
    b: Machine,
    s: Machine,
    network: [u8; 32],
    state_file: Vec<u8>,
    voice: Arc<Voice>,
    _sinks: Vec<UdpSocket>,
    seq: u32,
    last_send: u64,
    /// Every packet A's kernel was handed: (seq, when).
    sent: Vec<(u32, u64)>,
    /// What B's kernels received, kept across B's restarts.
    got: Vec<(u32, u64)>,
    /// A forwarder some scenario puts between two machines, pumped with each turn.
    proxy: Option<common::Proxy>,
    /// Whether A's kernel sends B its packet every 100 ms (R7.12 holds the pair's
    /// traffic).
    traffic: bool,
}

/// Entry 0's tokens: Ed25519 keys of this test alone (the Ed25519 half of a hybrid pair,
/// which signs a digest as a token does: an Ed25519 signature is deterministic, so the
/// first 64 bytes of a hybrid signature over the digest with no label are the token's).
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

/// Entry 0 of the test's network over the machines' keys.
fn birth(alpha: &Made, bravo: &Made, signer: &Made, hubs: [&Made; 2]) -> (SignedEntry, State) {
    let cv1 = cv1_entry0();
    let Change::Birth(base) = cv1.body.change(&P).expect("a birth") else {
        panic!("cv1's entry 0 is a birth");
    };
    let mut st: State = *base;
    for m in &mut st.members {
        let name: Vec<u8> = m.name.iter().copied().take_while(|b| *b != 0).collect();
        let k = match (&name[..], m.role) {
            (b"alpha", _) => alpha,
            (b"bravo", _) => bravo,
            (_, 5) => signer,
            _ => panic!("a member of cv1 this test does not know"),
        };
        m.peer_id = k.id;
        m.device = k.device.clone();
        m.s = k.s;
        m.ek_s = k.ek.clone();
    }
    st.members.sort_by_key(|m| m.peer_id);
    let model = st.hubs[0].clone();
    st.hubs = hubs
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let mut addr6 = model.addr6;
            addr6[15] = 1 + i as u8;
            Hub {
                peer_id: k.id,
                device: k.device.clone(),
                s: k.s,
                ek_s: k.ek.clone(),
                counter: 0,
                suites: model.suites,
                addr4: [198, 19, 0, 1 + i as u8],
                port4: 5000,
                addr6,
                port6: 5000,
            }
        })
        .collect();
    st.hubs.sort_by_key(|h| h.peer_id);
    let toks = tokens();
    let mut admin: Vec<[u8; 34]> = toks.iter().map(|t| t.1).collect();
    admin.sort();
    st.admin = admin;
    // The access rules (policy §1): cv1's one rule (role 1 to anyone, TCP 22) and the
    // test's traffic, UDP to port 5001, between any two members.
    st.rules.push(Rule {
        from_kind: 0,
        from: [0; 16],
        to_kind: 0,
        to: [0; 16],
        proto: 17,
        port_lo: 5001,
        port_hi: 5001,
    });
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
            let sig = k.sign(b"", &digest, Rnd::fresh(&mut Os)).expect("signs");
            Approval::Indexed(i as u8, sig[..64].try_into().unwrap())
        })
        .collect();
    let mut e = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    e.cosign = Some(
        signer_key()
            .sign(b"k5r cosign", &e.cosign_object(), Rnd::fresh(&mut Os))
            .expect("signs"),
    );
    (e, st)
}

/// The starting `top` of each machine (all with `est` the same), and the heartbeat a
/// machine's `Top` file holds, if any.
struct Disks {
    hubs: [(u64, Option<u64>); 2],
    members: u64,
}

impl Disks {
    const PLAIN: Disks = Disks {
        hubs: [(1000, None), (1000, None)],
        members: 1000,
    };
}

impl World {
    /// The world, nothing started; the voice speaks every `every_ms` at signer time
    /// `first` and up.
    fn new(disks: &Disks, first: u64, every_ms: u64) -> World {
        // Every record lists CV1's suite 1 alone: fine here, where no one joins (every
        // pair lists 1 and meets in suite 1, K5P §4.1).
        let hub_at = |i: u8| SocketAddr::from(([198, 19, 0, i], 5000));
        let (h1, k1) = Machine::new("hub1", Kind::Hub, hub_at(1));
        let (h2, k2) = Machine::new("hub2", Kind::Hub, hub_at(2));
        let (a, ka) = Machine::new("alpha", Kind::Member, "198.19.0.21:4000".parse().unwrap());
        let (b, kb) = Machine::new("bravo", Kind::Member, "198.19.0.22:4000".parse().unwrap());
        let (s, ks) = Machine::new("signer", Kind::Signer, "198.19.0.23:4000".parse().unwrap());
        let (e0, st) = birth(&ka, &kb, &ks, [&k1, &k2]);
        let network = e0.body.entry_id(&P);
        let roster = k5roster::reroot::Machine::start(&P, vec![e0.clone()], None)
            .expect("the test network's entry 0 is accepted");
        let state_file = files::state(&P, &roster.saved());
        let inner = |id: &PeerId| {
            let m = st
                .members
                .iter()
                .find(|m| &m.peer_id == id)
                .expect("a member");
            Ipv4Addr::from(m.v4)
        };
        let voice = Arc::new(Voice {
            network,
            base: first.saturating_sub(now_ms() / 1000),
            every_ms,
            silent: AtomicBool::new(false),
            newest: Mutex::new(None),
            issued: Mutex::new(Vec::new()),
        });
        let mut w = World {
            hubs: [h1, h2],
            a,
            b,
            s,
            network,
            state_file,
            voice,
            _sinks: Vec::new(),
            seq: 0,
            last_send: 0,
            sent: Vec::new(),
            got: Vec::new(),
            proxy: None,
            traffic: true,
        };
        w.a.inner = inner(&w.a.id);
        w.b.inner = inner(&w.b.id);
        w.s.inner = inner(&w.s.id);
        w.hubs[0].inner = Ipv4Addr::new(198, 18, 0, 201);
        w.hubs[1].inner = Ipv4Addr::new(198, 18, 0, 202);
        // The address maps: each machine sees the others at their path addresses; the
        // members' and the signer's paths to each other go to sockets nobody reads.
        let hub_pairs: Vec<(SocketAddr, SocketAddr)> =
            w.hubs.iter().map(|h| (h.real, h.virt)).collect();
        let pairs = |m: &Machine| (m.real, m.virt);
        let (pa, pb, ps) = (pairs(&w.a), pairs(&w.b), pairs(&w.s));
        for h in &mut w.hubs {
            h.map = vec![(h.real, h.virt), pa, pb, ps];
        }
        let mut sink = |v: SocketAddr| {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            let r = s.local_addr().unwrap();
            w._sinks.push(s);
            (r, v)
        };
        let (av, bv, sv) = (w.a.virt, w.b.virt, w.s.virt);
        let a_map = [vec![pa, sink(bv), sink(sv)], hub_pairs.clone()].concat();
        let b_map = [vec![pb, sink(av), sink(sv)], hub_pairs.clone()].concat();
        let s_map = [vec![ps, sink(av), sink(bv)], hub_pairs].concat();
        w.a.map = a_map;
        w.b.map = b_map;
        w.s.map = s_map;
        for (i, (top, held)) in disks.hubs.iter().enumerate() {
            let beat = held.map(|issued| heartbeat(network, issued));
            w.hubs[i].disk(&w.state_file, *top, beat);
        }
        for m in [&w.a, &w.b, &w.s] {
            m.disk(&w.state_file, disks.members, None);
        }
        w
    }

    /// The signer's path to hub `i` goes to a socket nobody reads.
    fn cut_signer_from_hub(&mut self, i: usize) {
        let v = self.hubs[i].virt;
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let r = sink.local_addr().unwrap();
        self._sinks.push(sink);
        for pair in &mut self.s.map {
            if pair.1 == v {
                *pair = (r, v);
            }
        }
    }

    fn hub_ids(&self) -> Vec<PeerId> {
        self.hubs.iter().map(|h| h.id).collect()
    }

    fn start_hub(&mut self, i: usize) {
        let n = self.network;
        self.hubs[i].start(n, None);
    }

    fn start_a(&mut self) {
        let n = self.network;
        self.a.start(n, None);
    }

    fn start_b(&mut self) {
        let n = self.network;
        self.b.start(n, None);
    }

    fn start_signer(&mut self) {
        let (n, hubs, voice) = (self.network, self.hub_ids(), Arc::clone(&self.voice));
        self.s.start(n, Some((&hubs, &voice)));
    }

    /// One turn: a packet from A to B every 100 ms while A runs; B's arrivals kept.
    fn pump(&mut self) {
        let t = now_ms();
        if self.traffic
            && t >= self.last_send + 100
            && let Some(up) = &self.a.up
        {
            self.seq += 1;
            up.kernel
                .send(&udp_packet(self.a.inner, self.b.inner, self.seq));
            self.sent.push((self.seq, t));
            self.last_send = t;
        }
        if let Some(up) = &self.b.up {
            self.got.append(&mut up.kernel.got.lock().unwrap());
        }
        if let Some(p) = &mut self.proxy {
            p.pump();
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    /// When the first packet sent at or after `t` reached B, if one has.
    fn data_since(&self, t: u64) -> Option<u64> {
        let first = self.sent.iter().find(|(_, at)| *at >= t)?.0;
        self.got
            .iter()
            .filter(|(seq, _)| *seq >= first)
            .map(|(_, at)| *at)
            .min()
    }

    /// Turns until `f` holds, at most `secs` seconds; else a failure that says what was
    /// waited for and where each node stands.
    fn until(&mut self, what: &str, secs: u64, mut f: impl FnMut(&World) -> bool) {
        let end = now_ms() + secs * 1000;
        while !f(self) {
            if now_ms() >= end {
                panic!("{what}: not within {secs} s\n{}", self.where_all());
            }
            self.pump();
        }
    }

    /// Turns for `secs` seconds; `f` must hold all the while.
    fn hold(&mut self, what: &str, secs: u64, mut f: impl FnMut(&World) -> bool) {
        let end = now_ms() + secs * 1000;
        while now_ms() < end {
            assert!(f(self), "{what}: broken\n{}", self.where_all());
            self.pump();
        }
    }

    fn where_all(&self) -> String {
        let mut s = String::new();
        for m in [&self.hubs[0], &self.hubs[1], &self.a, &self.b, &self.s] {
            let last = m.last();
            let view =
                m.up.as_ref()
                    .and_then(|u| u.daemon.node_view())
                    .map(|v| run::summary(&v));
            s.push_str(&format!(
                "{} ({}) up={} starts={:?} counts={:?} time={:?} view={:?}\n",
                m.name,
                short(&m.id),
                m.running(),
                m.starts,
                last.as_ref().map(|r| r.counts),
                last.as_ref().map(|r| r.time),
                view,
            ));
        }
        for m in [&self.a, &self.b, &self.s] {
            for h in &self.hubs {
                s.push_str(&format!(
                    "{}'s sessions with {} (ms of the clock): {}\n",
                    m.name,
                    h.name,
                    m.timeline(&h.id, 0)
                ));
            }
        }
        s.push_str(&format!(
            "voice: {} heartbeats, last {:?}; sent {} packets, B got {}\n",
            self.voice.count(),
            self.voice.last(),
            self.sent.len(),
            self.got.len()
        ));
        s
    }

    /// Everything started (hubs that `hubs` names), and A and B leased with data between
    /// them: the state each scenario starts from.
    fn settle(&mut self, hubs: &[usize]) {
        for i in hubs {
            self.start_hub(*i);
        }
        self.start_a();
        self.start_b();
        self.start_signer();
        let (a, b) = (self.a.id, self.b.id);
        let t = now_ms();
        self.until("A and B leased each other, and data reached B", 120, |w| {
            w.a.leased_now(&b) && w.b.leased_now(&a) && w.data_since(t).is_some()
        });
    }

    /// Hub `i`'s relay table: the path sets it holds, and the opens it refused by code
    /// (1 to 4).
    fn hub_relay(&self, i: usize) -> (usize, [u64; 4]) {
        let l = self.hubs[i]
            .up
            .as_ref()
            .and_then(|u| u.daemon.live())
            .expect("the hub is up");
        let (c, sets) = l.observer.relay_counts().1.expect("a hub's table");
        (sets, c.refused)
    }

    /// Says one effect at each hub as if its node had (`Said`), `make` given what the
    /// test holds there; waits until each hub's control thread has carried it out, and
    /// returns when the last did (the daemons' clock).
    fn say_at_hubs(&mut self, mut make: impl FnMut(&mut Said) -> Effect) -> u64 {
        let asked = now_ms();
        for h in &self.hubs {
            let mut o = h.over.lock().unwrap();
            let e = make(&mut o);
            o.queue.push(e);
            o.applied = None;
        }
        self.until("each hub carried out what was said", 10, |w| {
            w.hubs
                .iter()
                .all(|h| h.over.lock().unwrap().applied.is_some())
        });
        let done = self
            .hubs
            .iter()
            .filter_map(|h| h.over.lock().unwrap().applied)
            .max()
            .expect("applied");
        assert!(done >= asked, "applied {done} before asked {asked}");
        done
    }

    /// Whether neither hub holds a set, and B holds none for A at either hub; with
    /// `both`, A none for B either.
    fn no_sets(&self, both: bool) -> bool {
        let (a, b) = (self.a.id, self.b.id);
        let held = |m: &Machine, h: &PeerId, peer: &PeerId| {
            m.up.as_ref()
                .and_then(|u| u.daemon.live())
                .is_some_and(|l| l.observer.relay_held(h, peer).is_some())
        };
        (0..2).all(|i| self.hub_relay(i).0 == 0)
            && self
                .hub_ids()
                .iter()
                .all(|h| !held(&self.b, h, &a) && !(both && held(&self.a, h, &b)))
    }

    /// Every machine down, and its disk removed.
    fn end(mut self) {
        let [h0, h1] = &mut self.hubs;
        for m in [h0, h1, &mut self.a, &mut self.b, &mut self.s] {
            if m.running() {
                m.stop(true);
            }
            let _ = std::fs::remove_dir_all(&m.dir);
        }
    }
}

/// A's node since its last start: (heartbeats accepted, re-arms).
fn a_did(w: &World) -> (u64, u64) {
    let c = w.a.last().expect("A's node ran").counts;
    (c.heartbeats_accepted, c.rearms)
}

fn report(scenario: &str, by: &str, restart: u64, lease: u64, data: u64) {
    eprintln!(
        "RECOVERY {scenario}: brought back by {by}; leased {} ms and data at the peer {} ms \
         after the restart (the daemons' clock); no test step after the restart",
        lease - restart,
        data - restart
    );
}

// ---------------------------------------------------------------------------------------
// The scenarios.

/// A member restarts with the signer and both hubs up: back within seconds.
#[test]
fn a_member_restarts_with_the_signer_and_the_hubs_up() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    w.settle(&[0, 1]);
    let b = w.b.id;
    w.a.stop(true);
    w.start_a();
    let t0 = *w.a.starts.last().unwrap();
    w.until("A leased B again, and data from A reached B", 30, |w| {
        w.a.leased_since(&b, t0).is_some() && w.data_since(t0).is_some()
    });
    let lease = w.a.leased_since(&b, t0).unwrap();
    let data = w.data_since(t0).unwrap();
    // What gave the lease: the node's counts at the record that first leased B.
    let at =
        w.a.since(t0)
            .into_iter()
            .find(|r| r.ms == lease && r.effects.iter().any(|e| e.contains("direct=true")))
            .expect("the record");
    let by = if at.counts.heartbeats_accepted > 0 {
        "a heartbeat accepted (the signer's newest, from a hub)"
    } else {
        assert_eq!(at.counts.rearms, 1, "{at:?}");
        "a re-arm from both hubs (rule 7)"
    };
    assert!(
        lease - t0 < 10_000,
        "back within seconds: {} ms",
        lease - t0
    );
    report("member restart, signer and hubs up", by, t0, lease, data);
    w.end();
}

/// A member restarts while the signer is silent and both hubs are up: re-armed from the
/// hubs (rule 7), data again, and no new heartbeat.
#[test]
fn a_member_restarts_while_the_signer_is_silent() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    w.settle(&[0, 1]);
    w.voice.silent.store(true, Ordering::SeqCst);
    // Whatever was signed is delivered before the restart.
    let t = now_ms() + 3_000;
    w.until("3 s with the signer silent", 5, |_| now_ms() >= t);
    let (spoken, (_, issued, _)) = (w.voice.count(), w.voice.last().unwrap());
    let b = w.b.id;
    w.a.stop(true);
    let top_before = w.a.last().unwrap().time.0;
    w.start_a();
    let t0 = *w.a.starts.last().unwrap();
    w.until("A re-armed, leased B again, and data reached B", 30, |w| {
        w.a.leased_since(&b, t0).is_some() && w.data_since(t0).is_some()
    });
    let lease = w.a.leased_since(&b, t0).unwrap();
    let data = w.data_since(t0).unwrap();
    assert_eq!(a_did(&w), (0, 1), "re-armed once, no heartbeat accepted");
    assert_eq!(w.voice.count(), spoken, "no new heartbeat was signed");
    let now = w.a.last().unwrap().time;
    assert_eq!(now.0, top_before, "top does not move");
    assert_eq!(now.0, Some(issued), "top is the last heartbeat's");
    // Both hubs handed it the heartbeat it held.
    let by: BTreeSet<PeerId> = w.a.beats_since(t0).iter().map(|b| b.1).collect();
    assert!(
        w.hub_ids().iter().all(|h| by.contains(h)),
        "from both hubs (and any peer that holds it)"
    );
    report(
        "member restart, signer silent, both hubs up",
        "a re-arm from both hubs (rule 7)",
        t0,
        lease,
        data,
    );
    w.end();
}

/// A member restarts while the signer is silent and one of two hubs is down: no lease
/// (the stated limit); back on its own when that hub returns, with no new heartbeat.
#[test]
fn a_member_restarts_while_the_signer_is_silent_and_a_hub_is_down() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    w.settle(&[0, 1]);
    w.voice.silent.store(true, Ordering::SeqCst);
    let t = now_ms() + 3_000;
    w.until("3 s with the signer silent", 5, |_| now_ms() >= t);
    let spoken = w.voice.count();
    let (b, h1) = (w.b.id, w.hubs[0].id);
    w.hubs[1].stop(true);
    w.a.stop(true);
    w.start_a();
    let t0 = *w.a.starts.last().unwrap();
    w.until("A's session with the hub that is up", 30, |w| {
        w.a.session_since(&h1, t0).is_some() && !w.a.beats_since(t0).is_empty()
    });
    w.hold(
        "no lease and no data while the second hub is down",
        10,
        |w| w.a.leased_since(&b, t0).is_none() && w.data_since(t0).is_none(),
    );
    assert_eq!(a_did(&w), (0, 0), "nothing accepted, no re-arm");
    // The scenario's event: the second hub returns. Nothing else is done to any machine.
    w.start_hub(1);
    let t1 = *w.hubs[1].starts.last().unwrap();
    w.until(
        "A re-armed when the hub returned, and data reached B",
        120,
        |w| w.a.leased_since(&b, t1).is_some() && w.data_since(t1).is_some(),
    );
    let lease = w.a.leased_since(&b, t1).unwrap();
    let data = w.data_since(t1).unwrap();
    assert_eq!(a_did(&w), (0, 1), "re-armed once, no heartbeat accepted");
    assert_eq!(w.voice.count(), spoken, "no new heartbeat was signed");
    eprintln!(
        "RECOVERY member restart, signer silent, one hub down: no lease for {} ms while the \
         hub was down; brought back by a re-arm (rule 7) when it returned: leased {} ms and \
         data at the peer {} ms after the hub's return (the daemons' clock); the only test \
         step after the restart was the hub's return",
        t1 - t0,
        lease - t1,
        data - t1
    );
    w.end();
}

/// A site's power cut (CN136): both hubs and the member stop and start together while
/// the signer is silent; the member is re-armed from what the hubs saved.
#[test]
fn a_site_power_cut_while_the_signer_is_silent() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    w.settle(&[0, 1]);
    w.voice.silent.store(true, Ordering::SeqCst);
    let t = now_ms() + 3_000;
    w.until("3 s with the signer silent", 5, |_| now_ms() >= t);
    let (spoken, (_, issued, held)) = (w.voice.count(), w.voice.last().unwrap());
    let b = w.b.id;
    // The cut: every machine of the site stops at once, none told.
    w.hubs[0].stop(false);
    w.hubs[1].stop(false);
    w.a.stop(false);
    w.start_hub(0);
    w.start_hub(1);
    w.start_a();
    let t0 = *w.a.starts.last().unwrap();
    w.until(
        "A re-armed after the cut, and data reached B",
        RECOVERY_GUARD_S,
        |w| w.a.leased_since(&b, t0).is_some() && w.data_since(t0).is_some(),
    );
    let lease = w.a.leased_since(&b, t0).unwrap();
    let data = w.data_since(t0).unwrap();
    assert!(
        data - t0 <= RECOVERY_GUARD_S * 1000,
        "data {} ms after the cut",
        data - t0
    );
    assert_eq!(a_did(&w), (0, 1), "re-armed once, no heartbeat accepted");
    assert_eq!(w.voice.count(), spoken, "no new heartbeat was signed");
    // Each hub handed A the heartbeat it saved: the last one signed.
    for h in &w.hubs {
        assert!(
            w.a.beats_since(t0)
                .iter()
                .any(|(_, by, hash, _)| *by == h.id && *hash == held),
            "{} handed A its saved heartbeat",
            h.name
        );
        let last = h.last().unwrap();
        assert_eq!(last.time.0, Some(issued), "{}: top from its file", h.name);
        assert_eq!(last.counts.heartbeats_accepted, 0, "{}", h.name);
    }
    eprintln!(
        "RECOVERY site power cut: B's sessions with the hubs from their restart (ms): {}; {}",
        w.b.timeline(&w.hubs[0].id, t0),
        w.b.timeline(&w.hubs[1].id, t0)
    );
    report(
        "site power cut (CN136), signer silent",
        "a re-arm from the heartbeat each hub saved (rule 7)",
        t0,
        lease,
        data,
    );
    w.end();
}

/// A lost record (CN138): a member crashes within 60 s of a large heartbeat raise and
/// loses its `Top` file; it starts from its saved `est` and refuses an older recorded
/// heartbeat. The signer's next heartbeat, on its own schedule, brings it back.
///
/// The second hub was off and holds a recorded heartbeat of signer time 5,000 (above the
/// members' 1,000); the signer's first heartbeat is about 11,000 and its next 60 s later.
/// B starts only after A has been handed the recorded heartbeat, and the signer's machine
/// never reaches the second hub, so that no machine that holds the raise reaches the
/// second hub first.
#[test]
fn a_lost_record_after_a_large_raise() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let disks = Disks {
        hubs: [(1000, None), (5000, Some(5000))],
        members: 1000,
    };
    let mut w = World::new(&disks, 11_000, 60_000);
    // The signer never reaches the second hub here: its machine, which may hold the
    // raise (a member passes it on), would otherwise hand it there first.
    w.cut_signer_from_hub(1);
    let (b, h2) = (w.b.id, w.hubs[1].id);
    w.start_hub(0);
    w.start_a();
    w.start_signer();
    w.until("A accepted the signer's first heartbeat", 60, |w| {
        w.a.last()
            .is_some_and(|r| r.counts.heartbeats_accepted == 1)
    });
    let (raised_at, raise, _) = w.voice.issued.lock().unwrap()[0];
    let accepted = w.a.last().unwrap();
    assert_eq!(accepted.time.0, Some(raise), "top raised");
    assert!(accepted.time.1 >= Some(raise), "est raised");
    // `est` was written when the heartbeat raised it (draft 56).
    w.until("A's est on disk at the raise", 5, |w| {
        w.a.est_on_disk() >= raise
    });
    // The crash, within 60 s of the raise; the record of top, the heartbeat and the flag
    // is lost with it.
    w.a.stop(false);
    let crashed = now_ms();
    assert!(
        crashed < raised_at + 60_000,
        "the crash is within 60 s of the raise ({} ms)",
        crashed - raised_at
    );
    let saved_est = w.a.est_on_disk();
    std::fs::remove_file(w.a.dir.join(FileId::Top.name())).unwrap();
    w.start_hub(1);
    w.start_a();
    let t0 = *w.a.starts.last().unwrap();
    w.until(
        "the recorded heartbeat handed to A by the second hub",
        30,
        |w| {
            w.a.beats_since(t0)
                .iter()
                .any(|(_, by, _, issued)| *by == h2 && *issued == 5000)
        },
    );
    let after = w.a.last().unwrap();
    assert_eq!(
        after.counts.heartbeats_accepted, 0,
        "the old heartbeat refused"
    );
    assert_eq!(after.counts.rearms, 0);
    assert!(after.counts.heartbeats_refused >= 1);
    let (top, est) = after.time;
    assert!(
        top >= Some(raise) && est >= Some(raise),
        "A starts from the est it saved at the raise: top {top:?}, est {est:?}, raise {raise}"
    );
    assert!(w.a.leased_since(&b, t0).is_none(), "no lease from it");
    w.start_b();
    // Back: the signer's next heartbeat, on its schedule; no step after A's restart but
    // B's first start.
    w.until(
        "A leased by the signer's next heartbeat, and data reached B",
        120,
        |w| w.a.leased_since(&b, t0).is_some() && w.data_since(t0).is_some(),
    );
    let lease = w.a.leased_since(&b, t0).unwrap();
    let data = w.data_since(t0).unwrap();
    assert_eq!(a_did(&w), (1, 0), "one heartbeat accepted, no re-arm");
    let (_, next, _) = w.voice.last().unwrap();
    assert!(next > raise);
    eprintln!(
        "RECOVERY lost record (CN138): the raise {} -> {raise}, est {saved_est} on disk; \
         crashed {} ms after the raise with the Top file lost; A started at top {top:?} est \
         {est:?} and refused the recorded heartbeat of 5000 (handed by the second hub); \
         brought back by the signer's next heartbeat ({next}): leased {} ms and data at the \
         peer {} ms after the restart (the daemons' clock); after the restart the test only \
         started B (whose first start it is) and waited",
        disks.members,
        crashed - raised_at,
        lease - t0,
        data - t0
    );
    w.end();
}

/// A hub restarts: the members open their sessions and relayed paths with it again,
/// and data flows through it. The second hub stays down, so the restarted hub is the
/// only way between the members.
#[test]
fn a_hub_restarts() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    w.settle(&[0]);
    let h1 = w.hubs[0].id;
    let cut = now_ms();
    w.hubs[0].stop(false);
    w.start_hub(0);
    let t0 = *w.hubs[0].starts.last().unwrap();
    // What A sees of the hub and of B while it waits, at a few marks.
    let mut marks = vec![5_000u64, 15_000, 20_000, 25_000];
    w.until(
        "data from A at B through the restarted hub",
        RECOVERY_GUARD_S,
        |w| {
            if marks.first().is_some_and(|m| now_ms() >= t0 + m) {
                let m = marks.remove(0);
                eprintln!("DIAG hub restart +{m} ms: A: {}", w.a.diag(&[h1, w.b.id]));
                eprintln!("DIAG hub restart +{m} ms: signer: {}", w.s.diag(&[h1]));
            }
            w.data_since(t0).is_some()
        },
    );
    let data = w.data_since(t0).unwrap();
    assert!(
        data - t0 <= RECOVERY_GUARD_S * 1000,
        "data {} ms after the restart",
        data - t0
    );
    let a_session =
        w.a.session_since(&h1, t0)
            .expect("A's new session with the hub");
    let b_session =
        w.b.session_since(&h1, t0)
            .expect("B's new session with the hub");
    assert!(!w.hubs[1].running());
    eprintln!(
        "RECOVERY hub restart: the members' new sessions with it {} ms (A) and {} ms (B), \
         and data through it {} ms after its restart (the daemons' clock); no test step \
         after the restart. Sessions with the hub from the crash (ms): A {}; B {}; the \
         signer's machine {}",
        a_session - t0,
        b_session - t0,
        data - t0,
        w.a.timeline(&h1, cut),
        w.b.timeline(&h1, cut),
        w.s.timeline(&h1, cut),
    );
    w.end();
}

/// One hub restarts (clean), and the other crashes `gap` ms later (the whole-stack soak's
/// slow hub restart, job 34: events 55 and 56 of seed 3302 on macOS, 21 s apart, data back
/// in 31.35 s). Paths §5: data moves to a Validated relayed path through the other hub;
/// when the hub that restarted first has its paths back, data goes through it, without
/// waiting for the crashed hub's return. Returns when data reached B after the crash, from
/// the crash.
fn hub_after_hub(gap: u64, every_ms: u64) -> u64 {
    hub_after_hub_measured(gap, every_ms).data
}

/// What [`hub_after_hub_measured`] measured.
struct HubAfterHub {
    /// Data at B after the crash, from the crash.
    data: u64,
    /// A's and B's first `RELAY_OPEN` after the first hub's restart, from the restart.
    opens: [u64; 2],
    /// A's and B's new sessions with the restarted hub, from the restart.
    sessions: [u64; 2],
}

/// [`hub_after_hub`], with each member's first open after the restart and its new session
/// with the restarted hub (Relay draft 10, EN29 and EN30).
fn hub_after_hub_measured(gap: u64, every_ms: u64) -> HubAfterHub {
    let mut w = World::new(&Disks::PLAIN, 2000, every_ms);
    w.settle(&[0, 1]);
    let (h1, h2, a, b) = (w.hubs[0].id, w.hubs[1].id, w.a.id, w.b.id);
    // Relay §3: each member asks each hub it has a normal session with for the pair, so
    // each holds a set at both, each with its relayed path Validated, before the restart
    // (in a gate run a member held none at the hub that restarted, and the
    // restart caused no open).
    let mut said = 0;
    w.until(
        "each member's relayed path to the other through each hub, Validated",
        60,
        |w| {
            let ok = pair_sets_validated(w, &[h1, h2]);
            if !ok && now_ms() >= said + 10_000 {
                said = now_ms();
                eprintln!("DIAG sets: {}", pair_sets_diag(w, &[h1, h2]));
            }
            ok
        },
    );
    let opens = |m: &Machine| {
        m.up.as_ref()
            .and_then(|u| u.daemon.live())
            .map_or(0, |l| l.observer.relay_member_counters().opens)
    };
    let cut = now_ms();
    let before = [opens(&w.a), opens(&w.b)];
    w.hubs[1].stop(true);
    w.start_hub(1);
    let t1 = *w.hubs[1].starts.last().unwrap();
    let mut first_open: [Option<u64>; 2] = [None, None];
    let mut watch = |w: &World| {
        for (k, m) in [&w.a, &w.b].into_iter().enumerate() {
            if first_open[k].is_none() && opens(m) > before[k] {
                first_open[k] = Some(now_ms() - t1);
            }
        }
    };
    w.until(
        "the gap after the second hub's restart",
        gap / 1000 + 5,
        |w| {
            watch(w);
            now_ms() >= t1 + gap
        },
    );
    eprintln!(
        "DIAG gap {gap}: before the crash: A: {}",
        w.a.diag(&[h1, h2, b])
    );
    eprintln!(
        "DIAG gap {gap}: before the crash: B: {}",
        w.b.diag(&[h1, h2, a])
    );
    w.hubs[0].stop(false);
    w.start_hub(0);
    let t0 = *w.hubs[0].starts.last().unwrap();
    let mut marks = vec![2_000u64, 5_000, 10_000, 15_000, 20_000, 25_000, 30_000];
    w.until(
        "data from A at B after the first hub's crash",
        RECOVERY_GUARD_S + 10,
        |w| {
            watch(w);
            if marks.first().is_some_and(|m| now_ms() >= t0 + m) {
                let m = marks.remove(0);
                eprintln!(
                    "DIAG gap {gap}: crash +{m} ms: A: {}",
                    w.a.diag(&[h1, h2, b])
                );
                eprintln!(
                    "DIAG gap {gap}: crash +{m} ms: B: {}",
                    w.b.diag(&[h1, h2, a])
                );
            }
            w.data_since(t0).is_some()
        },
    );
    let data = w.data_since(t0).unwrap();
    let sessions = [
        w.a.session_since(&h2, t1).map(|t| t - t1),
        w.b.session_since(&h2, t1).map(|t| t - t1),
    ];
    eprintln!(
        "RECOVERY a hub crash {gap} ms after the other hub's restart (a heartbeat every \
         {every_ms} ms): data {} ms after the crash ({} ms after the other's restart). The \
         members' first RELAY_OPEN after the restart (A, B): {first_open:?} ms; their new \
         sessions with the restarted hub: {sessions:?} ms after its restart. Sessions from \
         the first restart (ms): A with the restarted hub {}, with the crashed hub {}; B {}, {}",
        data - t0,
        data - t1,
        w.a.timeline(&h2, cut),
        w.a.timeline(&h1, cut),
        w.b.timeline(&h2, cut),
        w.b.timeline(&h1, cut),
    );
    w.end();
    HubAfterHub {
        data: data - t0,
        opens: first_open.map(|o| o.expect("each member opened after the restart")),
        sessions: sessions.map(|s| s.expect("each member's new session with the restarted hub")),
    }
}

/// Each member holds a path set for the other at every hub of `hubs`, and as many
/// Validated relayed paths to the other (one lane each: one per hub).
fn pair_sets_validated(w: &World, hubs: &[PeerId]) -> bool {
    [(&w.a, w.b.id), (&w.b, w.a.id)].iter().all(|(m, peer)| {
        m.up.as_ref()
            .and_then(|u| u.daemon.live())
            .is_some_and(|l| {
                let o = &l.observer;
                let validated = o
                    .paths_of(peer, now_ms())
                    .iter()
                    .filter(|v| {
                        v.state == k5net_path::State::Validated
                            && matches!(v.via, k5net_path::Via::Relayed(_))
                    })
                    .count();
                hubs.iter().all(|h| o.relay_held(h, peer).is_some()) && validated >= hubs.len()
            })
    })
}

/// What each member holds of the pair at each hub, and its relayed paths to the other.
fn pair_sets_diag(w: &World, hubs: &[PeerId]) -> String {
    let mut s = String::new();
    for (name, m, peer) in [("A", &w.a, w.b.id), ("B", &w.b, w.a.id)] {
        let Some(l) = m.up.as_ref().and_then(|u| u.daemon.live()) else {
            s.push_str(&format!("{name} down; "));
            continue;
        };
        let o = &l.observer;
        let held: Vec<String> = hubs
            .iter()
            .map(|h| {
                format!(
                    "{}: {:?}",
                    short(h),
                    o.relay_held(h, &peer).map(|x| x.set_no)
                )
            })
            .collect();
        let paths: Vec<String> = o
            .paths_of(&peer, now_ms())
            .iter()
            .map(|v| format!("{:?}/{:?}", v.via, v.state))
            .collect();
        s.push_str(&format!(
            "{name}: sets {held:?}; paths {paths:?}; relay {:?}; member {:?}; ",
            o.relay_counts().0,
            o.relay_member_counters()
        ));
    }
    s
}

/// EN29's and EN30's bounds on the opens and the sessions, each with a slack of a second
/// for a loaded host (the relay's own timers run once a second; nothing else of this
/// file's bounds has any): each peer's open within 6.34 s of the restart, and its new
/// session with the restarted hub at most 15 s (`DEAD_AFTER`) after its open.
fn en29_opens_and_sessions(m: &HubAfterHub) {
    for k in 0..2 {
        assert!(
            m.opens[k] <= 6_340 + 1_000,
            "member {k}'s open {} ms after the restart",
            m.opens[k]
        );
        // `DEAD_AFTER` runs from that open or from an earlier non-empty packet to the hub
        // that nothing answered, whichever came first (relay §7, part 3): never later.
        let after = m.sessions[k] as i64 - m.opens[k] as i64;
        assert!(
            after <= 16_000,
            "member {k}'s new session {after} ms after its open"
        );
    }
}

/// The soak's gap: the restarted hub's relayed paths are back before the crash.
#[test]
fn a_hub_crashes_21_s_after_the_other_hub_restarts() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let d = hub_after_hub(21_000, 2_000);
    assert!(d <= 5_000, "data {d} ms after the crash");
}

/// A shorter gap: the crash comes before the restarted hub's sessions are back.
#[test]
fn a_hub_crashes_8_s_after_the_other_hub_restarts() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let d = hub_after_hub(8_000, 2_000);
    assert!(d <= RECOVERY_GUARD_S * 1000, "data {d} ms after the crash");
}

/// The soak's gap and the soak's signer, a heartbeat a minute: the members have not yet
/// noticed the first hub's restart when the second crashes (no Validated relayed path is
/// left), and data comes back through the first when they do, about 31 s after its
/// restart (relay §3's 10 s and `DEAD_AFTER`'s 15 s;: 9.9 to 10.0 s
/// after the crash on Linux). The bound is the guard of the other hub-restart scenarios.
#[test]
fn a_hub_crashes_21_s_after_the_other_hub_restarts_with_a_heartbeat_a_minute() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let d = hub_after_hub(21_000, 60_000);
    assert!(d <= RECOVERY_GUARD_S * 1000, "data {d} ms after the crash");
}

/// What one machine's data loop shows of its sessions with `peer`: each slot's kind, and
/// its pair-key state (refresher or not; current, previous and pending key; Done).
fn sessions_with(m: &Machine, peer: &PeerId) -> String {
    let Some(live) = m.up.as_ref().and_then(|u| u.daemon.live()) else {
        return "down".into();
    };
    let o = &live.observer;
    let look = o.key_look(peer);
    let slots: Vec<String> = look
        .sessions
        .iter()
        .map(|(s, _, k)| format!("{s:?}:{k:?}"))
        .collect();
    let pk = o
        .peers()
        .into_iter()
        .find(|p| &p.id == peer)
        .and_then(|p| p.pair_key)
        .map(|k| {
            format!(
                "refresher={} current={} previous={} pending={} done={}",
                k.refresher,
                k.current.is_some(),
                k.previous.is_some(),
                k.pending.is_some(),
                k.done
            )
        })
        .unwrap_or_else(|| "no pair-key state".into());
    format!(
        "[{}] {pk}; pair-key frames ignored {}",
        slots.join(" "),
        o.endpoint_counters().pair_key_ignored
    )
}

/// Whether `m`'s current session with `peer` is a normal one.
fn normal_with(m: &Machine, peer: &PeerId) -> bool {
    m.up.as_ref()
        .and_then(|u| u.daemon.live())
        .is_some_and(|l| {
            l.observer.key_look(peer).sessions.iter().any(|(s, _, k)| {
                *s == k5p::session::Slot::Current && *k == k5p::session::Kind::Normal
            })
        })
}

/// A member restarts without its pair key for the hub, which still holds its own (job
/// 37; a key file that lost that hub's lines, as a restored backup or a
/// damaged file would leave it). The member keeps its static key (a key file removed
/// whole is a new machine, which the roster does not know) and its pair key with the
/// other member. The second hub is down, so the hub is the members' only way.
///
/// **What the specs give.** The member's INIT names no key, so the hub answers it
/// restricted (K5P §4.2, "Which psk"); the hub's normal session with the member's old
/// process stays, and is dead only 15 s after the first non-empty packet the hub sends on
/// it that nothing answers (§5 `DEAD_AFTER`; §8.4 "A dead session does not count").
/// Until then the hub ignores a `PK1` on the restricted session, or, as the refresher,
/// starts no exchange there (§8.4, "What the rule costs"). Nothing relay or the paths
/// give the member goes on a restricted session (relay §1, Paths §0), so the member has
/// no relayed path, and the pair no data, until the exchange commits and a normal
/// session with the hub is made (§8.5). What the hub sends on that session that is not
/// empty is the control plane's: each new heartbeat (Control §6.1, a hub pushes each to
/// every peer) and a `HEAD` every 60 s (Control §4.1).
///
/// Returns, from the restart: the member's normal session with the hub, and data at
/// the other member.
fn without_the_hub_pair_key(every_ms: u64, a_refreshes: bool) -> (u64, u64) {
    // The refresher is the smaller `peer_id` (K5P §8.1), and the ids come from keys made
    // here: a world is made until A is (or is not) the refresher of its pair with the hub.
    let mut w = loop {
        let w = World::new(&Disks::PLAIN, 2000, every_ms);
        if (w.a.id < w.hubs[0].id) == a_refreshes {
            break w;
        }
        w.end();
    };
    w.settle(&[0]);
    let (h1, a) = (w.hubs[0].id, w.a.id);
    w.until(
        "the hub and A each hold a pair key for the other",
        30,
        |w| normal_with(&w.a, &h1) && normal_with(&w.hubs[0], &a),
    );
    w.a.stop(true);
    // A's key file without the hub's lines: the static key and B's pair key stay.
    let mut key = keyfile::load(&keyfile::path(&w.a.dir)).expect("A's key file");
    assert!(
        key.pair(&h1).is_some(),
        "A's key file held a pair key for the hub"
    );
    assert!(
        key.pair(&w.b.id).is_some(),
        "A's key file held a pair key for B"
    );
    key.set_pair(h1, keyfile::PairKeys::default());
    keyfile::save(&w.a.dir, &key).expect("written");
    let hub_before = sessions_with(&w.hubs[0], &a);
    assert!(
        hub_before.contains("current=true"),
        "the hub still holds a pair key for A: {hub_before}"
    );
    w.start_a();
    let t0 = *w.a.starts.last().unwrap();
    let refresher = if a < h1 { "A" } else { "the hub" };
    eprintln!(
        "DIAG no pair key (heartbeat every {every_ms} ms): the refresher is {refresher}; the \
         hub before A's restart: {hub_before}"
    );
    // Every change of what A and the hub show of each other, as it happens.
    let (mut last_a, mut last_h) = (String::new(), String::new());
    let mut normal_at = None;
    w.until(
        "data from A at B through the hub, after A's restart without its pair key for it",
        WITHOUT_PAIR_KEY_WAIT_S,
        |w| {
            let at = now_ms() - t0;
            let (sa, sh) = (sessions_with(&w.a, &h1), sessions_with(&w.hubs[0], &a));
            if sa != last_a {
                eprintln!("DIAG no pair key +{at} ms: A with the hub: {sa}");
                last_a = sa;
            }
            if sh != last_h {
                eprintln!("DIAG no pair key +{at} ms: the hub with A: {sh}");
                last_h = sh;
            }
            if at / 30_000 != (at.saturating_sub(15)) / 30_000 {
                let st = |m: &Machine| {
                    m.up.as_ref().and_then(|u| u.daemon.live()).map(|l| {
                        let s = l.observer.stats();
                        let pv = l.observer.peers();
                        let other = if m.kind == Kind::Hub { a } else { h1 };
                        let v = pv
                            .iter()
                            .find(|p| p.id == other)
                            .map(|p| (p.session, p.wants, p.current));
                        format!(
                            "send_failed_handshake {} hub_redials {}; the other's view {v:?}",
                            s.send_failed_handshake, s.hub_redials
                        )
                    })
                };
                eprintln!(
                    "DIAG no pair key +{at} ms: A {:?}; the hub {:?}; A leased B {:?}; \
                     heartbeats at A {}",
                    st(&w.a),
                    st(&w.hubs[0]),
                    w.a.leased_since(&w.b.id, t0).map(|t| t - t0),
                    w.a.beats_since(t0).len(),
                );
            }
            if normal_at.is_none() && normal_with(&w.a, &h1) {
                normal_at = Some(at);
            }
            w.data_since(t0).is_some()
        },
    );
    let data = w.data_since(t0).unwrap() - t0;
    let normal = normal_at.expect("A had a normal session with the hub before data moved");
    eprintln!(
        "RECOVERY member restart without its pair key for the hub (heartbeat every {every_ms} \
         ms, refresher {refresher}): A's normal session with the hub {normal} ms and data at \
         B {data} ms after the restart (the daemons' clock); no test step after the restart. \
         Sessions with the hub from the restart (ms): A {}; B {}",
        w.a.timeline(&h1, t0),
        w.b.timeline(&h1, t0),
    );
    w.end();
    (normal, data)
}

/// How long the no-pair-key scenarios wait for data, in seconds: above `REJECT_AFTER`
/// (180 s, K5P §5), the most any stale session can last, so a run that goes on until the
/// hub's old session ends is measured rather than cut off.
const WITHOUT_PAIR_KEY_WAIT_S: u64 = 400;

/// A is the refresher (the smaller `peer_id`); the signer every 2 s, so the lease is no
/// limit. The hub ignores A's `PK1` on the restricted session while its session with A's
/// old process counts (K5P §8.4, "O takes pair-key frames from one session only"); that
/// one is dead 15 s after the first non-empty packet the hub sent on it (the hub's `HEAD`
/// to A's new session goes there, its best session with A), and A's next resend of
/// `PK1` (§8.4's `T`, 500 ms doubling to 8 s) commits. Measured (job 37, Linux): A's
/// normal session with the hub 15.59 to 15.65 s after the restart, data at B 16.10 to
/// 16.45 s. Bound: the hub-restart scenarios' 35 s.
#[test]
fn a_member_restarts_without_its_pair_key_for_the_hub() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let (normal, data) = without_the_hub_pair_key(2_000, true);
    eprintln!("NO-PAIR-KEY A refreshes: normal {normal} ms, data {data} ms");
    assert!(
        normal <= RECOVERY_GUARD_S * 1000 && data <= RECOVERY_GUARD_S * 1000,
        "the normal session {normal} ms and data {data} ms after the restart"
    );
}

/// The hub is the refresher. Its trigger was the restricted session becoming Established
/// while its session with A's old process still counted, so none fired (K5P §8.4,
/// Triggers); that session is dead 15 s later, but §8.4's way out ("R's handshake under
/// `DEAD_AFTER` completes restricted") needs the hub to initiate, and a hub never
/// initiates (Paths §6, §7.1: it has no address to send an INIT to; k5-net-path gives a
/// hub no INIT target). A, the other side, has no pair key and sends no `PK_REQ` (§8.4's
/// row needs a current key). So the pair waits until A's restricted session ends at its
/// own `REJECT_AFTER` (180 s, K5P §5; the hub's old session ends at its own a little
/// before): A's next session with the hub is restricted, becomes Established with no
/// normal session at the hub, and that is the hub's trigger. Bound asserted:
/// `REJECT_AFTER` and 15 s; measured 180.2 s (job 37, Linux). (Before job 37 A never made
/// that next session: its want for the hub had been withdrawn and nothing asked again,
/// .)
#[test]
fn a_member_restarts_without_its_pair_key_for_the_hub_that_refreshes() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let (normal, data) = without_the_hub_pair_key(2_000, false);
    eprintln!("NO-PAIR-KEY the hub refreshes: normal {normal} ms, data {data} ms");
    let bound = k5p::session::REJECT_AFTER_MS + 15_000;
    assert!(
        normal <= bound && data <= bound,
        "the normal session {normal} ms and data {data} ms after the restart (bound {bound} ms)"
    );
}

// ---------------------------------------------------------------------------------------
// Relay gap 1, the clocked rows (relay group C, `spec/vectors/relay-group-c.json` rows
// EN29, EN30 and R7.12): the reference's records replayed through whole daemons on this
// file's clock. The instants are read from the record; each part is checked with the
// slack its own constant states, and the order of the events is checked.
//
// What this clock is not: the record's one-way time between a peer and a hub is 20 ms;
// here it is loopback, so every part that holds a round trip uses the round trip
// measured here. And the record restarts hub 1 at its worst phase (just after A's
// 5-second measurement of its path through hub 1 was answered, B's a second later); here
// the restart goes just after a packet was heard on A's path through that hub, and the
// phase reached is printed. So each member's open is held to the record's bound (6.34 s
// of the restart), and printed beside the record's; every part that follows an open is
// checked against the record's own distance from that open.
// ---------------------------------------------------------------------------------------

/// A row of `spec/vectors/relay-group-c.json`.
fn group_c(id: &str) -> json::Json {
    let path = format!(
        "{}/../../spec/vectors/relay-group-c.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    json::Json::parse(&text)
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id} in relay-group-c"))
        .clone()
}

/// The record's part `name`, in ms of its clock.
fn part(row: &json::Json, name: &str) -> u64 {
    row.get("parts").get(name).number()
}

/// The slack each part is checked with, and why (ms).
/// A loaded host: this file's turns are 10 ms apart, the daemons' threads share the
/// host with the five machines, and the relay's own timers run once a second.
const SLACK_HOST_MS: u64 = 1_000;
/// A part that follows another by K5P's or the paths' own timers, measured at this file's
/// turns (10 ms apart) on both ends.
const SLACK_STEP_MS: u64 = 500;
/// How much earlier than the record's distance a part may come: two of this file's turns.
const EARLY_MS: u64 = 50;

/// What one machine's data loop shows of its relayed path to `peer` through `hub`.
fn relayed_via(m: &Machine, hub: &PeerId, peer: &PeerId) -> Vec<k5net_path::PathView> {
    let Some(l) = m.up.as_ref().and_then(|u| u.daemon.live()) else {
        return Vec::new();
    };
    let o = &l.observer;
    o.paths_of(peer, now_ms())
        .into_iter()
        .filter(|v| {
            v.table == k5net_path::Table::Pair
                && matches!(v.via, k5net_path::Via::Relayed(r) if o.relay_hub(r) == Some(*hub))
        })
        .collect()
}

/// Whether `m` has a Validated relayed path to `peer` through `hub`.
fn validated_via(m: &Machine, hub: &PeerId, peer: &PeerId) -> bool {
    relayed_via(m, hub, peer)
        .iter()
        .any(|v| v.state == k5net_path::State::Validated)
}

/// The set `m` holds for `peer` at `hub`.
fn set_at(m: &Machine, hub: &PeerId, peer: &PeerId) -> Option<k5net_relay::member::Held> {
    m.up.as_ref()
        .and_then(|u| u.daemon.live())
        .and_then(|l| l.observer.relay_held(hub, peer))
}

/// `m`'s relay opens so far.
fn opens_of(m: &Machine) -> u64 {
    m.up.as_ref()
        .and_then(|u| u.daemon.live())
        .map_or(0, |l| l.observer.relay_member_counters().opens)
}

/// What hub `i` has forwarded so far (0 while it is down).
fn forwarded_by(w: &World, i: usize) -> u64 {
    w.hubs[i]
        .up
        .as_ref()
        .and_then(|u| u.daemon.live())
        .map_or(0, |l| l.observer.relay_counts().0.forwarded)
}

/// The round trip measured here: A's relayed path to B (ms, at least 1).
fn relayed_rtt(w: &World) -> u64 {
    let b = w.b.id;
    w.a.up
        .as_ref()
        .and_then(|u| u.daemon.live())
        .and_then(|l| {
            l.observer
                .paths_of(&b, now_ms())
                .iter()
                .filter(|v| matches!(v.via, k5net_path::Via::Relayed(_)))
                .filter_map(|v| v.srtt_ms)
                .max()
        })
        .unwrap_or(1)
        .max(1)
}

/// The two hubs as the record names them, here: (the hub that restarts, "hub 1"; the one
/// whose relayed path carries the pair's data, "hub 2", which crashes). The second is the
/// one that forwards the most of A's packets in two seconds.
fn hubs_as_recorded(w: &mut World) -> (usize, usize) {
    let before = [forwarded_by(w, 0), forwarded_by(w, 1)];
    let end = now_ms() + 2_000;
    while now_ms() < end {
        w.pump();
    }
    let d = [
        forwarded_by(w, 0) - before[0],
        forwarded_by(w, 1) - before[1],
    ];
    if d[0] >= d[1] { (1, 0) } else { (0, 1) }
}

/// The restart of hub `ri` at the record's phase, as near as this clock gets: just after a
/// packet was heard on A's relayed path to B through it. Returns the restart's instant
/// and the phase reached: how long before it a packet was last heard on A's and on B's
/// relayed path through that hub.
fn restart_at_the_phase(w: &mut World, ri: usize) -> (u64, [Option<u64>; 2]) {
    let (hr, a, b) = (w.hubs[ri].id, w.a.id, w.b.id);
    let heard = |m: &Machine, peer: &PeerId| {
        relayed_via(m, &hr, peer)
            .iter()
            .filter_map(|v| v.alive_at)
            .max()
    };
    let first = heard(&w.a, &b);
    let end = now_ms() + 12_000;
    while heard(&w.a, &b) == first {
        assert!(
            now_ms() < end,
            "nothing heard on A's path through the hub in 12 s"
        );
        w.pump();
    }
    let r = now_ms();
    let phase = [
        heard(&w.a, &b).map(|t| r.saturating_sub(t)),
        heard(&w.b, &a).map(|t| r.saturating_sub(t)),
    ];
    w.hubs[ri].stop(true);
    w.start_hub(ri);
    (r, phase)
}

/// What an EN29 or EN30 replay measured, each in ms from the restart unless said.
#[derive(Debug)]
struct Replay {
    /// The phase reached (ms since a packet was last heard on A's and B's relayed path
    /// through the restarting hub, at the restart).
    phase: [Option<u64>; 2],
    /// The round trip measured here (A's relayed path to B).
    rtt: u64,
    /// A's and B's first `RELAY_OPEN` after the restart, and whether each went while the
    /// member still held its old session with the hub (no new one told up yet).
    opens: [u64; 2],
    on_old: [bool; 2],
    /// A's and B's new sessions with the restarted hub.
    sessions: [u64; 2],
    /// The restarted hub's refusals with code 3 once both sessions were up.
    refused_3: u64,
    /// When both members held the restarted hub's new set (another `set_no`).
    grant: u64,
    /// When both had a Validated relayed path through it again.
    validated: u64,
    /// The crash, from the restart.
    crash: u64,
    /// Data at B again, from the crash.
    data: u64,
    /// When A first held no path to B it may send on (Validated or Suspect, Paths §5)
    /// after the crash, from the crash; and whether it held one again, other than the
    /// restarted hub's, before that hub's path was Validated.
    stopped: Option<u64>,
    sent_while_stopped: bool,
}

/// EN29 or EN30 (`row`) replayed with a heartbeat every `every_ms`.
fn replay_hub_after_hub(row: &json::Json, every_ms: u64) -> Replay {
    let gap = row.get("crash_ms").number() - row.get("restart_ms").number();
    let mut w = World::new(&Disks::PLAIN, 2000, every_ms);
    w.settle(&[0, 1]);
    let (a, b) = (w.a.id, w.b.id);
    let ids = [w.hubs[0].id, w.hubs[1].id];
    w.until(
        "each member's relayed path to the other through each hub, Validated",
        60,
        |w| pair_sets_validated(w, &ids),
    );
    let (ri, ci) = hubs_as_recorded(&mut w);
    let hr = w.hubs[ri].id;
    let old = [set_at(&w.a, &hr, &b), set_at(&w.b, &hr, &a)].map(|s| s.map(|h| h.set_no));
    let rtt = relayed_rtt(&w);
    let opens0 = [opens_of(&w.a), opens_of(&w.b)];
    let refused0 = |w: &World| w.hub_relay(ri).1[2];
    let (r, phase) = restart_at_the_phase(&mut w, ri);
    eprintln!(
        "REPLAY {} (a heartbeat every {every_ms} ms): the phase reached at the restart: a \
         packet last heard on A's path through the restarting hub {:?} ms before it, on \
         B's {:?} ms (the record: just after A's measurement was answered, B's a second \
         later)",
        row.get("id").text(),
        phase[0],
        phase[1]
    );
    let refused_base = refused0(&w);
    // Whether A holds a path to B it may send on (Validated or Suspect, Paths §5), other
    // than the restarted hub's: "with no path Validated or Suspect, sending stops".
    let may_send = |w: &World| {
        w.a.up
            .as_ref()
            .and_then(|u| u.daemon.live())
            .is_some_and(|l| {
                let o = &l.observer;
                o.paths_of(&b, now_ms()).iter().any(|v| {
                    matches!(
                        v.state,
                        k5net_path::State::Validated | k5net_path::State::Suspect
                    ) && !matches!(v.via, k5net_path::Via::Relayed(x) if o.relay_hub(x) == Some(hr))
                })
            })
    };
    let (mut opens, mut on_old) = ([None; 2], [false; 2]);
    let (mut grant, mut validated, mut crash) = (None, None, None);
    let (mut stopped, mut sent_while_stopped) = (None::<u64>, false);
    let end = r + gap + 60_000;
    loop {
        assert!(
            now_ms() < end,
            "{}: not done within {} s of the restart: opens {opens:?}, grant {grant:?}, \
             validated {validated:?}, crash {crash:?}\n{}",
            row.get("id").text(),
            (end - r) / 1000,
            w.where_all()
        );
        w.pump();
        let t = now_ms();
        for (k, (m, peer)) in [(&w.a, b), (&w.b, a)].into_iter().enumerate() {
            if opens[k].is_none() && opens_of(m) > opens0[k] {
                opens[k] = Some(t - r);
                on_old[k] = m.session_since(&hr, r).is_none();
            }
            let _ = peer;
        }
        let sessions = [w.a.session_since(&hr, r), w.b.session_since(&hr, r)];
        let new_sets = [set_at(&w.a, &hr, &b), set_at(&w.b, &hr, &a)].map(|s| s.map(|h| h.set_no));
        if grant.is_none()
            && sessions.iter().all(Option::is_some)
            && new_sets
                .iter()
                .zip(&old)
                .all(|(n, o)| n.is_some() && n != o)
        {
            grant = Some(t - r);
        }
        if grant.is_some()
            && validated.is_none()
            && validated_via(&w.a, &hr, &b)
            && validated_via(&w.b, &hr, &a)
        {
            validated = Some(t - r);
        }
        if crash.is_none() && t >= r + gap {
            // "Crashes and stays down".
            w.hubs[ci].stop(false);
            crash = Some(now_ms() - r);
        }
        if let Some(c) = crash
            && validated.is_none()
        {
            let may = may_send(&w);
            match stopped {
                None if !may => stopped = Some(t - r - c),
                Some(_) if may => sent_while_stopped = true,
                _ => {}
            }
        }
        if let (Some(c), Some(_)) = (crash, validated)
            && w.data_since(r + c).is_some()
        {
            break;
        }
    }
    let crash = crash.unwrap();
    let data = w.data_since(r + crash).unwrap() - (r + crash);
    let rep = Replay {
        phase,
        rtt,
        opens: opens.map(|o| o.expect("each member opened after the restart")),
        on_old,
        sessions: [w.a.session_since(&hr, r), w.b.session_since(&hr, r)]
            .map(|s| s.expect("each member's new session with the restarted hub") - r),
        refused_3: refused0(&w) - refused_base,
        grant: grant.unwrap(),
        validated: validated.unwrap(),
        crash,
        data,
        stopped,
        sent_while_stopped,
    };
    eprintln!(
        "REPLAY {} (a heartbeat every {every_ms} ms): measured {rep:?}; the record (ms from \
         its restart): A's open {} and B's {}, new sessions {} and {}, grant {}, validated \
         {}, data {} ms after the crash",
        row.get("id").text(),
        part(row, "A's open on its old session") - 10_100,
        part(row, "B's open on its old session") - 10_100,
        part(row, "A's new session") - 10_100,
        part(row, "B's new session") - 10_100,
        part(row, "grant") - 10_100,
        part(row, "A's new relayed path Validated") - 10_100,
        (row.get("data_back_after_the_crash_s")
            .text()
            .parse::<f64>()
            .unwrap_or(-1.0)
            * 1000.0) as i64,
    );
    w.end();
    rep
}

/// A row's number in seconds, as ms.
fn seconds_ms(row: &json::Json, key: &str) -> u64 {
    let s = row.get(key).text();
    (s.parse::<f64>().unwrap_or_else(|_| panic!("{key}: {s}")) * 1000.0).round() as u64
}

/// The checks of an EN29 or EN30 replay against its record.
fn check_replay(row: &json::Json, m: &Replay) {
    let id = row.get("id").text();
    eprintln!(
        "REPLAY {id}: checked at the phase reached: A {:?} ms, B {:?} ms",
        m.phase[0], m.phase[1]
    );
    let restart = row.get("restart_ms").number();
    for (k, who) in ["A", "B"].iter().enumerate() {
        // Each member's open: the record's bound, 6.34 s of the restart (§7 part 1 with
        // every rto at most 333 ms), on its old session.
        assert!(
            m.opens[k] <= 6_340 + SLACK_HOST_MS,
            "{id}: {who}'s open {} ms after the restart (bound 6,340 ms, slack {SLACK_HOST_MS})",
            m.opens[k]
        );
        assert!(m.on_old[k], "{id}: {who}'s open went on its old session");
        // Its new session: the record's distance from its open (DEAD_AFTER's 15 s, then
        // one round trip to the hub).
        let want = part(row, &format!("{who}'s new session"))
            - part(row, &format!("{who}'s open on its old session"));
        let got = m.sessions[k] as i64 - m.opens[k] as i64;
        assert!(
            got + EARLY_MS as i64 >= want as i64 - 40
                && got <= (want + m.rtt + SLACK_STEP_MS) as i64,
            "{id}: {who}'s new session {got} ms after its open; the record {want} ms (one \
             round trip there 40 ms, here {} ms; slack {SLACK_STEP_MS})",
            m.rtt
        );
    }
    // The order of the record's events: the member whose session came first opened on it
    // and was refused with code 3, the other having none (when the two came apart).
    let (first, second) = (
        m.sessions[0].min(m.sessions[1]),
        m.sessions[0].max(m.sessions[1]),
    );
    if second > first + SLACK_STEP_MS {
        assert!(
            m.refused_3 >= 1,
            "{id}: the first member's open on its new session refused with code 3"
        );
    }
    // The grant: the record's distance from the later session (its open there, one way to
    // the hub and back to the members).
    let want =
        part(row, "grant") + 20 - part(row, "A's new session").max(part(row, "B's new session"));
    assert!(
        m.grant >= second && m.grant - second <= want + m.rtt + SLACK_STEP_MS,
        "{id}: both members held the new set {} ms after the later session; the record {want} \
         ms (slack {SLACK_STEP_MS})",
        m.grant as i64 - second as i64
    );
    // The new relayed paths: Validated a probe's round trip after the grant arrived.
    let want = part(row, "A's new relayed path Validated") - (part(row, "grant") + 20);
    assert!(
        m.validated >= m.grant && m.validated - m.grant <= want + m.rtt + SLACK_STEP_MS,
        "{id}: both new relayed paths Validated {} ms after the grant; the record {want} ms \
         (slack {SLACK_STEP_MS})",
        m.validated - m.grant
    );
    // §7: the pair's path through the restarted hub Validated before the crash or within
    // 21.34 s and five round trips of the restart.
    assert!(
        m.validated <= m.crash || m.validated <= 21_340 + 5 * m.rtt + SLACK_HOST_MS,
        "{id}: the path through the restarted hub Validated {} ms after the restart",
        m.validated
    );
    let data_record = seconds_ms(row, "data_back_after_the_crash_s");
    match id {
        "EN29" => {
            // Data within 5 s of the crash; the record's 2.0 s, with the host's slack.
            assert!(m.data <= 5_000, "{id}: data {} ms after the crash", m.data);
            assert!(
                m.data <= data_record + SLACK_HOST_MS,
                "{id}: data {} ms after the crash; the record {data_record} ms (slack \
                 {SLACK_HOST_MS})",
                m.data
            );
        }
        "EN30" => {
            // Data within 13.34 s and five round trips of the crash, and as soon as the
            // path through the restarted hub is Validated (the record: 36 ms after).
            assert!(
                m.data <= 13_340 + 5 * m.rtt + SLACK_HOST_MS,
                "{id}: data {} ms after the crash",
                m.data
            );
            let validated_after_crash = m.validated.saturating_sub(m.crash);
            assert!(
                m.data <= validated_after_crash + SLACK_STEP_MS,
                "{id}: data {} ms after the crash, the path Validated {validated_after_crash} \
                 ms after it",
                m.data
            );
            // Meanwhile, with no path Validated or Suspect, sending stops: the record's
            // 2 s after the crash.
            let want = row.get("sending_stopped_from_ms").number() - row.get("crash_ms").number();
            let stopped = m
                .stopped
                .expect("A held no path it may send on after the crash");
            assert!(
                stopped <= want + SLACK_STEP_MS,
                "{id}: A held no path it may send on from {stopped} ms after the crash; the \
                 record stops sending {want} ms after it (slack {SLACK_STEP_MS})"
            );
            assert!(
                !m.sent_while_stopped,
                "{id}: A held a path it may send on again before the restarted hub's was Validated"
            );
        }
        _ => unreachable!(),
    }
    let _ = restart;
}

/// EN29 (relay group C, row [0]), a heartbeat every 2 s: the reference's record replayed.
#[test]
fn en29_replayed_a_hub_crashes_21_s_after_the_other_restarts_heartbeat_every_2_s() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let row = group_c("EN29");
    let m = replay_hub_after_hub(&row, 2_000);
    check_replay(&row, &m);
}

/// EN29 with a heartbeat a minute: "the same with either heartbeat".
#[test]
fn en29_replayed_a_hub_crashes_21_s_after_the_other_restarts_heartbeat_a_minute() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let row = group_c("EN29");
    let m = replay_hub_after_hub(&row, 60_000);
    check_replay(&row, &m);
}

/// EN30 (row [1]), a heartbeat every 2 s: the crash 8 s after the restart.
#[test]
fn en30_replayed_a_hub_crashes_8_s_after_the_other_restarts_heartbeat_every_2_s() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let row = group_c("EN30");
    let m = replay_hub_after_hub(&row, 2_000);
    check_replay(&row, &m);
}

/// EN30 with a heartbeat a minute.
#[test]
fn en30_replayed_a_hub_crashes_8_s_after_the_other_restarts_heartbeat_a_minute() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let row = group_c("EN30");
    let m = replay_hub_after_hub(&row, 60_000);
    check_replay(&row, &m);
}

/// R7.12 (row [2]): a pair with no traffic is not measured. Hub 1 restarts while the pair
/// has had no traffic for a minute (Paths §6: no measurement, no probing); for the
/// record's 49.9 s after the restart nothing opens and the relayed path through hub 1
/// stays Validated; then traffic starts, and the parts run from then: each open within
/// 6.34 s of it, the new path Validated within 21.34 s and five round trips of it (the
/// record: the opens 1,115 ms and the path 16,275 ms after it).
///
/// Whole daemons have what the record's world has not: the control plane's `HEAD`, one a
/// minute on each session with a hub (Control §4.1). The first a member sends the
/// restarted hub is unanswered, and K5P's `DEAD_AFTER` runs from it if it came before the
/// open (K5P §5). So: `DEAD_AFTER` runs from the earlier of the open and
/// that `HEAD`, and the new path is measured from there; "no open before 60 s" is asserted
/// for a member only when its `HEAD` did not come 15 s or more before the traffic (case
/// 1); otherwise its open comes with the new session that `HEAD` gave (case 2). Each run
/// prints the case each member took. The members' sessions with the hubs are renewed by
/// hand 10.1 s before the restart: the record's sessions are that old at it, and `REKEY_AFTER`
/// (120 s, at once for a hub session) must not come inside the row.
#[test]
fn r7_12_replayed_a_pair_with_no_traffic_meets_the_dead_ids_when_traffic_starts() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let row = group_c("R7.12");
    // The record: traffic from 60 s, the restart at 10.1 s.
    let (start, restart) = (60_000u64, 10_100u64);
    let opens_rec = [
        row.get("opens_ms").get("A").number() - start,
        row.get("opens_ms").get("B").number() - start,
    ];
    let validated_rec = row.get("new_path_validated_ms").number() - start;
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    w.settle(&[0, 1]);
    let (a, b) = (w.a.id, w.b.id);
    let ids = [w.hubs[0].id, w.hubs[1].id];
    w.until(
        "each member's relayed path to the other through each hub, Validated",
        60,
        |w| pair_sets_validated(w, &ids),
    );
    let (ri, _) = hubs_as_recorded(&mut w);
    let hr = w.hubs[ri].id;
    let rtt = relayed_rtt(&w);
    let old = [set_at(&w.a, &hr, &b), set_at(&w.b, &hr, &a)].map(|s| s.map(|h| h.set_no));
    // No traffic: after a minute the pair has none (Paths §6).
    w.traffic = false;
    let quiet = now_ms();
    let validated_all = |w: &World| {
        ids.iter()
            .all(|h| validated_via(&w.a, h, &b) && validated_via(&w.b, h, &a))
    };
    // For its first 60 s of quiet the pair still has traffic (Paths §6: an IP packet in
    // the last 60 s), so its paths are still measured, and a response a loaded host is
    // slow to deliver can make one Suspect for a moment: nothing is asserted then.
    let until_renewal = quiet + 53_000;
    while now_ms() < until_renewal {
        w.pump();
    }
    // The record's sessions with the hubs are 10.1 s old at the restart: renewed here by
    // hand now, so that K5P's REKEY_AFTER (120 s, at once for a hub session) does not come
    // inside the row's 76 s, as it does not there.
    let renewed = now_ms();
    for m in [&w.a, &w.b] {
        let l = m.up.as_ref().and_then(|u| u.daemon.live()).expect("up");
        for h in &ids {
            l.observer
                .connect_by_hand(h, now_ms())
                .expect("a handshake with the hub by hand");
        }
    }
    w.until("the members' new sessions with both hubs", 10, |w| {
        ids.iter().all(|h| {
            w.a.session_since(h, renewed).is_some() && w.b.session_since(h, renewed).is_some()
        })
    });
    // From 62 s of quiet, the pair has had no traffic for a minute and a second check's
    // time: no path of it is measured, and each relayed path is Validated and stays so
    // until the restart (the row's starting point).
    let no_traffic = quiet + 62_000;
    while now_ms() < no_traffic {
        w.pump();
    }
    let wait_until = renewed + restart;
    assert!(
        wait_until > now_ms(),
        "the restart's instant {wait_until} is past the quiet's checks at {}",
        now_ms()
    );
    while now_ms() < wait_until {
        assert!(
            validated_all(&w),
            "the relayed paths through each hub Validated while the pair has no traffic: \
             broken {} ms into the quiet\n{}",
            now_ms() - quiet,
            pair_sets_diag(&w, &ids)
        );
        w.pump();
    }
    let opens0 = [opens_of(&w.a), opens_of(&w.b)];
    let r = now_ms();
    w.hubs[ri].stop(true);
    w.start_hub(ri);
    eprintln!(
        "REPLAY R7.12: the restart {} ms after the pair's last packet",
        r - quiet
    );
    // Until the record's traffic (49.9 s after the restart): what each member does, kept
    // to be judged below (the case depends on the control plane's HEAD, see there).
    let mut opens: [Option<u64>; 2] = [None, None];
    let mut left: [Option<u64>; 2] = [None, None];
    let watch = |w: &World, opens: &mut [Option<u64>; 2], left: &mut [Option<u64>; 2]| {
        let now = now_ms();
        for (k, (m, peer)) in [(&w.a, b), (&w.b, a)].into_iter().enumerate() {
            if opens[k].is_none() && opens_of(m) > opens0[k] {
                opens[k] = Some(now - r);
            }
            if left[k].is_none() && !validated_via(m, &hr, &peer) {
                left[k] = Some(now - r);
            }
        }
    };
    while now_ms() < r + (start - restart) {
        watch(&w, &mut opens, &mut left);
        w.pump();
    }
    // Traffic starts.
    w.traffic = true;
    let t = now_ms() - r;
    let mut validated = None::<u64>;
    let end = now_ms() + validated_rec + 5 * rtt + SLACK_HOST_MS + 10_000;
    while opens.iter().any(Option::is_none) || validated.is_none() {
        assert!(
            now_ms() < end,
            "R7.12: opens {opens:?}, validated {validated:?} (ms from the restart; the \
             traffic from {t})\n{}",
            w.where_all()
        );
        watch(&w, &mut opens, &mut left);
        let new_sets = [set_at(&w.a, &hr, &b), set_at(&w.b, &hr, &a)].map(|s| s.map(|h| h.set_no));
        if validated.is_none()
            && new_sets
                .iter()
                .zip(&old)
                .all(|(n, o)| n.is_some() && n != o)
            && validated_via(&w.a, &hr, &b)
            && validated_via(&w.b, &hr, &a)
        {
            validated = Some(now_ms() - r);
        }
        w.pump();
    }
    let opens = opens.map(Option::unwrap);
    let validated = validated.unwrap();
    // The control plane's HEAD (ctype 0x10, Control §4.1, one a minute on each session
    // with a hub) that each member's node sent the restarted hub after the restart: the
    // first is unanswered there, and K5P's DEAD_AFTER runs from it if it came before the
    // open (K5P §5: 15 s from the first non-empty packet sent since one last
    // authenticated). The record's world has no control plane.
    let sessions = [w.a.session_since(&hr, r), w.b.session_since(&hr, r)].map(|s| s.map(|x| x - r));
    // Only a HEAD sent on the old session: one sent when the new session came up is
    // answered.
    let head_to_hub = format!("send 0x10 to {}", hex::encode(&hr));
    let first_head = |m: &Machine, session: Option<u64>| {
        m.since(r)
            .iter()
            .find(|rec| rec.effects.contains(&head_to_hub))
            .map(|rec| rec.ms - r)
            .filter(|h| session.is_none_or(|s| *h < s))
    };
    let heads = [first_head(&w.a, sessions[0]), first_head(&w.b, sessions[1])];
    w.end();
    // Where DEAD_AFTER ran from at each member: the earlier of its open and its first
    // HEAD to the restarted hub.
    let dead_from: [u64; 2] = [0, 1].map(|k| heads[k].map_or(opens[k], |h| h.min(opens[k])));
    // The case, for each member: a HEAD between the restart and 15 s before the traffic
    // gives it a new session, and with it an open (relay §3's second case), before the
    // traffic (case 2); otherwise nothing opens before the traffic (case 1).
    let early = heads.map(|h| h.is_some_and(|h| h + 15_000 <= t));
    for (k, who) in ["A", "B"].iter().enumerate() {
        eprintln!(
            "REPLAY R7.12: {who}: {}",
            if early[k] {
                "case 2, a HEAD to the restarted hub more than 15 s before the traffic: the \
                 open comes with the new session"
            } else {
                "case 1, no HEAD to the restarted hub more than 15 s before the traffic: no \
                 open before it"
            }
        );
    }
    eprintln!(
        "REPLAY R7.12 (ms from the restart, the traffic from {t}): the members' first HEAD \
         to the restarted hub {heads:?}, their opens {opens:?}, their new sessions \
         {sessions:?}, DEAD_AFTER from {dead_from:?}, the path through it left Validated \
         {left:?}, the new path Validated at both {validated}; round trip {rtt} ms; the \
         record (from the traffic): the opens {opens_rec:?}, the new path {validated_rec}"
    );
    for (k, who) in ["A", "B"].iter().enumerate() {
        let session = sessions[k].expect("a new session with the restarted hub");
        if early[k] {
            // The open comes with the session DEAD_AFTER gave (relay §3's second case).
            let h = heads[k].expect("its HEAD");
            assert!(
                session + EARLY_MS >= h + 15_000
                    && session <= h + 15_000 + rtt + SLACK_STEP_MS
                    && opens[k] + EARLY_MS >= session
                    && opens[k] <= session + SLACK_STEP_MS,
                "R7.12, case 2: {who}'s HEAD at {h}, new session at {session}, open at {} ms",
                opens[k]
            );
        } else {
            // No open while the pair has no traffic, the path through the restarted hub
            // Validated (not measured) until then.
            assert!(
                opens[k] >= t,
                "R7.12, case 1: {who}'s open {} ms after the restart, before the traffic at \
                 {t}",
                opens[k]
            );
            assert!(
                early.iter().any(|e| *e) || left[k].is_none_or(|l| l >= t),
                "R7.12, case 1: {who}'s path through the restarted hub left Validated at {:?} \
                 ms, before the traffic at {t}",
                left[k]
            );
            // From the traffic: the open within 6.34 s, and the record's (the first
            // measurement, unanswered, Suspect for a second).
            let after = opens[k] - t;
            assert!(
                after <= 6_340 + SLACK_HOST_MS && after <= opens_rec[k] + SLACK_HOST_MS,
                "R7.12, case 1: {who}'s open {after} ms after the traffic started; bound 6,340 \
                 ms, the record {} ms (slack {SLACK_HOST_MS})",
                opens_rec[k]
            );
            // Its new session: 15 s from where DEAD_AFTER ran from, one round trip.
            assert!(
                session + EARLY_MS >= dead_from[k] + 15_000
                    && session <= dead_from[k] + 15_000 + rtt + SLACK_STEP_MS,
                "R7.12, case 1: {who}'s new session at {session} ms, DEAD_AFTER from {} ms",
                dead_from[k]
            );
        }
    }
    // The new path through the restarted hub, from where DEAD_AFTER ran from at the later
    // member: the record's distance from the later open (DEAD_AFTER's 15 s, the sessions,
    // the grant and a probe), and within 21.34 s and five round trips of the traffic.
    let later = dead_from[0].max(dead_from[1]);
    let want = validated_rec - opens_rec[0].max(opens_rec[1]);
    assert!(
        validated + EARLY_MS >= later + want - 160
            && validated <= later + want + 2 * rtt + SLACK_STEP_MS,
        "R7.12: the new path Validated {} ms after DEAD_AFTER's start at the later member; the \
         record {want} ms after the later open (slack {SLACK_STEP_MS})",
        validated as i64 - later as i64
    );
    assert!(
        validated <= t + 21_340 + 5 * rtt + SLACK_HOST_MS,
        "R7.12: the new path Validated {} ms after the traffic started",
        validated as i64 - t as i64
    );
}

/// A gate run (EN29 and EN30 failed once on a busy host; the first open
/// after the restart came only from the other hub's crash, and one member made no new
/// session with the restarted hub). The sequence made certain: the pair's data finds its
/// way through the first hub while the second is down; the second comes up. Each member
/// asks the second hub for the pair when its session with it is Established (relay §3's
/// first case: it needs the path and has no set there), so each holds a set at both
/// hubs, each Validated. The second hub then crashes and restarts: each member's relayed
/// path through it, which worked, goes to Probing and the open of §3's third case goes
/// at once; `DEAD_AFTER` from it gives each a new session with the restarted hub. Before
/// the fix a member asked only the hubs it had a normal session with when it first had
/// data for the pair, and opened again only pairs it had once asked a hub for: it held no
/// set at the second hub, nothing of it went to Probing, and no open came.
#[test]
fn a_hub_that_comes_up_after_the_pairs_data_is_asked_and_its_restart_noticed() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    w.settle(&[0]);
    let (h1, h2) = (w.hubs[0].id, w.hubs[1].id);
    w.start_hub(1);
    let up = *w.hubs[1].starts.last().unwrap();
    let mut said = 0;
    w.until(
        "each member's set at the second hub, its relayed path Validated",
        90,
        |w| {
            let ok = pair_sets_validated(w, &[h1, h2]);
            if !ok && now_ms() >= said + 10_000 {
                said = now_ms();
                eprintln!("DIAG sets: {}", pair_sets_diag(w, &[h1, h2]));
            }
            ok
        },
    );
    eprintln!(
        "RECOVERY sets at the hub that came up late: both Validated {} ms after it came up",
        now_ms() - up
    );
    let opens = |m: &Machine| {
        m.up.as_ref()
            .and_then(|u| u.daemon.live())
            .map_or(0, |l| l.observer.relay_member_counters().opens)
    };
    let before = [opens(&w.a), opens(&w.b)];
    w.hubs[1].stop(false);
    w.start_hub(1);
    let t1 = *w.hubs[1].starts.last().unwrap();
    let mut first: [Option<u64>; 2] = [None, None];
    w.until(
        "each member's open and new session with the restarted hub",
        RECOVERY_GUARD_S + 10,
        |w| {
            for (k, m) in [&w.a, &w.b].into_iter().enumerate() {
                if first[k].is_none() && opens(m) > before[k] {
                    first[k] = Some(now_ms() - t1);
                }
            }
            first.iter().all(Option::is_some)
                && w.a.session_since(&h2, t1).is_some()
                && w.b.session_since(&h2, t1).is_some()
        },
    );
    let m = HubAfterHub {
        data: 0,
        opens: first.map(|o| o.expect("an open")),
        sessions: [
            w.a.session_since(&h2, t1).unwrap() - t1,
            w.b.session_since(&h2, t1).unwrap() - t1,
        ],
    };
    eprintln!(
        "RECOVERY the late hub's restart: the members' opens {:?} ms and new sessions {:?} ms \
         after it",
        m.opens, m.sessions
    );
    w.end();
    en29_opens_and_sessions(&m);
}

/// Whether `m`'s data loop holds a restricted session with `peer`, in any slot.
fn restricted_with(m: &Machine, peer: &PeerId) -> bool {
    m.up.as_ref()
        .and_then(|u| u.daemon.live())
        .is_some_and(|l| {
            l.observer
                .key_look(peer)
                .sessions
                .iter()
                .any(|(_, _, k)| *k == k5p::session::Kind::Restricted)
        })
}

/// K5P §8.4 (draft 50's note): R abandons an exchange that has not finished 30 s
/// after it began, and erases the restricted session it ran in. When R is a hub, O, a
/// member, still holds that session, and a hub starts no handshake: the member must make
/// the next session. Since K5P draft 56 O's end goes by `RESTRICTED_AFTER` (§8.5: 45 s
/// after it became Established, its only session with the hub), and the member's
/// standing want then makes that session.
///
/// The sequence: the hub is the pair's refresher (the smaller `peer_id`); A reaches it
/// through a forwarder; A restarts without its pair key for the hub (as's test),
/// so their new session is restricted, and the hub's trigger (its old normal session
/// dead, §8.5's `PK_PING` having made `DEAD_AFTER` run) starts an exchange on it. Every
/// `PK2` A sends is lost (the forwarder drops A's large transport packets to the hub), so
/// the hub abandons the exchange and erases the session; the loss ends there. Measured:
/// from the abandonment to A's next normal session with the hub, and to data at B.
///
/// **Before draft 56 it was not within the 35 s of the other recovery scenarios** (job 39,
/// Linux: A kept its restricted session to its `REJECT_AFTER`, and its
/// normal session came 135.5 s after the abandonment). What is
/// asserted now: A's normal session with the hub within `RESTRICTED_AFTER` and one
/// handshake (its 5 s give-up, §9.1) of the hub's abandonment; data at B within the old
/// bound, `REJECT_AFTER` and 15 s of A's restart.
#[test]
fn a_hub_that_refreshes_abandons_an_exchange_and_the_member_makes_the_next_session() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = loop {
        let w = World::new(&Disks::PLAIN, 2000, 2_000);
        if w.hubs[0].id < w.a.id {
            break w;
        }
        w.end();
    };
    let (h1, a) = (w.hubs[0].id, w.a.id);
    // A and the hub reach each other through a forwarder.
    let mut p = common::Proxy::new();
    p.a = w.hubs[0].real;
    p.b = w.a.real;
    let at = p.addr();
    let (hv, av) = (w.hubs[0].virt, w.a.virt);
    for pair in w.a.map.iter_mut().filter(|x| x.1 == hv) {
        pair.0 = at;
    }
    for pair in w.hubs[0].map.iter_mut().filter(|x| x.1 == av) {
        pair.0 = at;
    }
    w.proxy = Some(p);
    w.settle(&[0]);
    w.until(
        "the hub and A each hold a pair key for the other",
        30,
        |w| normal_with(&w.a, &h1) && normal_with(&w.hubs[0], &a),
    );
    w.a.stop(true);
    let mut key = keyfile::load(&keyfile::path(&w.a.dir)).expect("A's key file");
    key.set_pair(h1, keyfile::PairKeys::default());
    keyfile::save(&w.a.dir, &key).expect("written");
    w.proxy.as_mut().unwrap().drop_long_from_b = 600;
    w.start_a();
    let t0 = *w.a.starts.last().unwrap();
    w.until("the hub's restricted session with A", 60, |w| {
        restricted_with(&w.hubs[0], &a)
    });
    let made = now_ms();
    eprintln!(
        "DIAG abandon: the hub's restricted session with A {} ms after A's restart: hub {}; A {}",
        made - t0,
        sessions_with(&w.hubs[0], &a),
        sessions_with(&w.a, &h1)
    );
    let (mut last_a, mut last_h) = (String::new(), String::new());
    w.until(
        "the hub abandons its exchange and erases the restricted session",
        90,
        |w| {
            let (sa, sh) = (sessions_with(&w.a, &h1), sessions_with(&w.hubs[0], &a));
            if sa != last_a || sh != last_h {
                eprintln!("DIAG abandon +{} ms: A {sa}; hub {sh}", now_ms() - t0);
                (last_a, last_h) = (sa, sh);
            }
            !restricted_with(&w.hubs[0], &a)
        },
    );
    let abandoned = now_ms();
    let dropped = w.proxy.as_ref().unwrap().dropped;
    w.proxy.as_mut().unwrap().drop_long_from_b = 0;
    assert!(dropped > 0, "A's large packets to the hub were dropped");
    // (A's end goes by RESTRICTED_AFTER, 45 s after it was made: about when the hub's
    // abandonment comes, so whether A still holds it here is a race, and not asserted.)
    eprintln!(
        "DIAG abandon: the hub erased the session {} ms after it was made ({dropped} of A's \
         packets dropped); A {}",
        abandoned - made,
        sessions_with(&w.a, &h1)
    );
    let mut normal = None;
    w.until(
        "A's normal session with the hub, and data at B, after the abandonment",
        k5p::session::RESTRICTED_AFTER_MS / 1000 + 60,
        |w| {
            let (sa, sh) = (sessions_with(&w.a, &h1), sessions_with(&w.hubs[0], &a));
            if sa != last_a || sh != last_h {
                eprintln!("DIAG abandon +{} ms: A {sa}; hub {sh}", now_ms() - t0);
                (last_a, last_h) = (sa, sh);
            }
            if normal.is_none() && normal_with(&w.a, &h1) {
                normal = Some(now_ms() - abandoned);
            }
            normal.is_some() && w.data_since(abandoned).is_some()
        },
    );
    let normal = normal.unwrap();
    let data = w.data_since(abandoned).unwrap() - abandoned;
    eprintln!(
        "RECOVERY a hub that refreshes abandoned its exchange: A's normal session with it \
         {normal} ms and data at B {data} ms after the abandonment. Sessions with the hub \
         from A's restart (ms): A {}; the hub's with A {}",
        w.a.timeline(&h1, t0),
        w.hubs[0].timeline(&a, t0),
    );
    let from_start = abandoned - t0 + data;
    w.end();
    let bound = k5p::session::RESTRICTED_AFTER_MS + 5_000;
    assert!(
        normal <= bound,
        "A's normal session {normal} ms after the hub's abandonment (bound {bound} ms: \
         RESTRICTED_AFTER and one handshake)"
    );
    let bound = k5p::session::REJECT_AFTER_MS + 15_000;
    assert!(
        from_start <= bound,
        "data at B {from_start} ms after A's restart (bound {bound} ms)"
    );
}

// ---------------------------------------------------------------------------------------
// What a hub enforces (`spec/k5net-policy-v1.md` §5): the pair, with whole daemons. A
// hub's working state changes here as the test says it in place of the hub's node
// (`Said`): a real node changes it only by signed roster entries and notices, which this
// network has no signer's role to make.

/// Policy §5, the pair: a hub grants a relayed path only to a pair that its own working
/// state's rules connect (`may_talk`, relay §3 step 3: refused with code 2), whatever the
/// members' own states say; when a change of its rules ends `may_talk`, it deletes the
/// pair's set in that step, with `RELAY_CLOSE` to both (relay §7, EN6), and nothing the
/// pair sends after crosses it (§5: "two members that no rule connects ... get nothing
/// through a hub").
///
/// The members' rules connect them throughout (the test's UDP 5001, any member to any);
/// their direct path is blocked, so a hub is their only way. Both hubs start with no rule;
/// then their own rules (the same as the members'); then none again.
#[test]
fn a_hub_relays_only_a_pair_its_rules_connect() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    for h in &w.hubs {
        h.over.lock().unwrap().rules = Some(Vec::new());
    }
    w.start_hub(0);
    w.start_hub(1);
    w.start_a();
    w.start_b();
    w.start_signer();
    let (a, b, hubs) = (w.a.id, w.b.id, w.hub_ids());
    let t = now_ms();
    w.until(
        "A and B leased each other, each with a session with both hubs, and both hubs \
         refusing the pair with code 2",
        120,
        |w| {
            w.a.leased_now(&b)
                && w.b.leased_now(&a)
                && hubs
                    .iter()
                    .all(|h| w.a.session_since(h, 0).is_some() && w.b.session_since(h, 0).is_some())
                && (0..2).all(|i| w.hub_relay(i).1[1] > 0)
        },
    );
    w.hold(
        "nothing of the pair through a hub whose rules don't connect it",
        8,
        |w| w.data_since(t).is_none() && w.no_sets(true),
    );
    let refused = [w.hub_relay(0).1, w.hub_relay(1).1];
    // The hubs' own rules: the pair is connected.
    let lifted = w.say_at_hubs(|o| {
        o.rules = None;
        let (rules, members) = o.policy.clone().expect("the hub's node gave its rules");
        Effect::Policy { rules, members }
    });
    w.until(
        "data through a hub once its rules connect the pair",
        30,
        |w| w.data_since(lifted).is_some(),
    );
    let through = w.data_since(lifted).unwrap() - lifted;
    w.until("the pair's set at a hub", 10, |w| {
        (0..2).any(|i| w.hub_relay(i).0 > 0)
    });
    // No rule again.
    let cut = w.say_at_hubs(|o| {
        o.rules = Some(Vec::new());
        let (_, members) = o.policy.clone().expect("the hub's node gave its rules");
        Effect::Policy {
            rules: Vec::new(),
            members,
        }
    });
    w.until(
        "the sets gone at both hubs, and at both members (RELAY_CLOSE to both)",
        5,
        |w| w.no_sets(true),
    );
    let gone = now_ms() - cut;
    w.hold("nothing sent 500 ms after the change crosses", 8, |w| {
        w.data_since(cut + 500).is_none()
    });
    eprintln!(
        "POLICY hub: no rule, refused with code 2 ({refused:?}); rules given, data through \
         {through} ms after; rules taken away, every set gone within {gone} ms and nothing \
         sent after crossed in 8 s"
    );
    w.end();
}

/// Policy §5 with relay §7's first row: a member that a hub's working state suspends (a
/// notice) or removes loses every relayed path through that hub at once: its sets are
/// deleted, `RELAY_CLOSE` goes to the other peer, and nothing it sends crosses the hub
/// after. Admitted again, the pair is relayed again.
#[test]
fn a_member_suspended_or_removed_at_the_hub_loses_its_relayed_paths() {
    let _one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let mut w = World::new(&Disks::PLAIN, 2000, 2_000);
    w.settle(&[0, 1]);
    let a = w.a.id;
    w.until("the pair's set at a hub", 30, |w| {
        (0..2).any(|i| w.hub_relay(i).0 > 0)
    });
    let admit = |o: &mut Said| {
        o.admits
            .get(&a)
            .cloned()
            .expect("the hub's node admitted A")
    };
    // Suspended: K5P §2's door at the hub, and no relayed path.
    let cut = w.say_at_hubs(|o| Effect::Admit {
        peer: a,
        record: admit(o).0,
        suspended: true,
        data: Lease::default(),
    });
    w.until(
        "A's sets gone at both hubs, and B's (RELAY_CLOSE)",
        5,
        |w| w.no_sets(false),
    );
    let suspended_gone = now_ms() - cut;
    w.hold(
        "nothing from A 500 ms after its suspension crosses",
        8,
        |w| w.data_since(cut + 500).is_none(),
    );
    // Admitted again, as the node had it.
    let back = w.say_at_hubs(|o| {
        let (record, suspended, data) = admit(o);
        Effect::Admit {
            peer: a,
            record,
            suspended,
            data,
        }
    });
    w.until("data through a hub once A is admitted again", 60, |w| {
        w.data_since(back).is_some()
    });
    let again = w.data_since(back).unwrap() - back;
    w.until("the pair's set at a hub", 10, |w| {
        (0..2).any(|i| w.hub_relay(i).0 > 0)
    });
    // Removed.
    let removed = w.say_at_hubs(|_| Effect::Forget { peer: a });
    w.until(
        "A's sets gone at both hubs, and B's (RELAY_CLOSE)",
        5,
        |w| w.no_sets(false),
    );
    let removed_gone = now_ms() - removed;
    w.hold("nothing from A 500 ms after its removal crosses", 8, |w| {
        w.data_since(removed + 500).is_none()
    });
    eprintln!(
        "POLICY hub: A suspended, every set gone within {suspended_gone} ms; admitted again, \
         data through {again} ms after; removed, every set gone within {removed_gone} ms; \
         nothing sent after either crossed in 8 s"
    );
    w.end();
}
