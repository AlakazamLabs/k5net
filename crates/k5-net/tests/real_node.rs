//! The daemon's control side with REAL nodes (`k5node::Node`): a hub and two members, three
//! data loops in one process over stand-in TUNs and real UDP on loopback, each with its
//! control thread (`node::run`) over a state directory of its own, on one virtual clock.
//!
//! The roster is the reference's entry 0 (`vectors/control/ref/tier1/cv1.json`: members
//! alpha, role 1, and bravo, role 2; the signer's machine; one hub at 198.19.0.1:5000; one
//! rule, role 1 to anyone on TCP 22), each machine with the static and device keys of
//! `vectors/control/inputs.json`. The test signer is the vectors' active signer (seed 24
//! repeated): it signs the heartbeat the hub saved. As in the relay test the direct path
//! between the members is blocked, so everything between them goes through the hub.
//!
//! - **Without a heartbeat** (every machine's `top` is 900, from no heartbeat): the members
//!   have normal sessions with the hub (control §6.3 rule 6), and each node admits the other
//!   member with no lease, so a packet A sends to B never arrives.
//! - **With the heartbeat the hub saved** (issued 1000): the hub hands it to each member
//!   at its session's start (control §6.1, draft 55), the members accept it, their nodes
//!   admit each other with both leases, k5-p makes a normal session between them, and A's
//!   packets reach B, none before A's node gave that lease.
//!
//! **The access rules** (`spec/k5net-policy-v1.md` §3) are the roster's one rule, role 1
//! to anyone on TCP 22: A (role 1) sends B a TCP segment to port 22 and a UDP datagram
//! to port 443 by turns. Every TCP one that crosses reaches B; no UDP one ever does: A's
//! own check refuses it before it is sealed, records "no rule" and tells A's sender with
//! an ICMP "administratively prohibited" from B's address, at most 10 a second.
//!
//! Every input each control thread gave its node is recorded with its instant and the
//! effects the node answered, and replayed against a new `k5node::Node`: the same effects,
//! in the same order.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::objects::Heartbeat;
use k5control::sig::{HybridSecret, Rnd};
use k5net_daemon::dataplane::{Dataplane, Settings};
use k5net_daemon::keyfile::{KeyFile, NodeKey};
use k5net_daemon::node::run::Plane;
use k5net_daemon::node::run::{self, Handle};
use k5net_daemon::node::{
    Answer, ControlNode, Effect, FileId, FreshBytes, HubAddr, Input, JoinFrom, Key, KeyKind,
    Missing, Now, PeerId, ReadId, Role, SessionKind, WriteId,
};
use k5net_daemon::policy::form::Dir;
use k5net_daemon::policy::refusal::Reason;
use k5net_daemon::random::OsEntropy;
use k5node::files::{self, Top};
use k5p::session::{Kind, Slot};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

type Loop = Dataplane<FakeTun, OsEntropy>;

const P: RustCrypto = RustCrypto;

/// The world's virtual clock, for the control threads.
static NOW: AtomicU64 = AtomicU64::new(0);

/// One world at a time. The control threads read the
/// clock through a plain `fn() -> u64` (`run::Settings::clock`), so it is this one
/// process-wide static; and the harness runs a file's tests in parallel threads. Two
/// worlds at once would each step it to their own instant and reset it to 0 at their
/// start, and each node would stamp its inputs, and run its timers, on whichever world
/// stepped it last: an instant a node recorded would then say nothing about the test's
/// own clock (the failure: B's lease stamped 4621 ms, A's 4761 ms, and the first packet
/// seen at 1210 ms of the test's own clock).
static ONE_WORLD: Mutex<()> = Mutex::new(());

fn now() -> u64 {
    NOW.load(Ordering::Relaxed)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// The string value of `key` in the reference's file (its first occurrence).
fn field(text: &str, key: &str) -> String {
    let at = text
        .find(&format!("\"{key}\": \""))
        .unwrap_or_else(|| panic!("{key} in cv1.json"));
    let rest = &text[at + key.len() + 5..];
    rest[..rest.find('"').expect("the value's end")].to_string()
}

/// Entry 0 and the network's id, from the reference's bytes.
fn entry0() -> (SignedEntry, [u8; 32]) {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/control/ref/tier1/cv1.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let e0 = SignedEntry::decode(&unhex(&field(&text, "signed_entry"))).expect("entry 0");
    let id: [u8; 32] = unhex(&field(&text, "network_id"))
        .try_into()
        .expect("32 bytes");
    assert_eq!(e0.body.entry_id(&P), id, "the network is named by entry 0");
    (e0, id)
}

/// Entry 0 of a world of the test's own, for the join tests: CV1's state with every
/// record listing both suites (fixed, not this CPU's), approved by two test tokens
/// and co-signed by CV1's signer (the one [`heartbeat`] signs with). CV1's records list
/// suite 1 alone, a value no machine writes (control §3.3, L186), and K5P §4.9 puts a
/// joiner's first INIT in suite 2: a hub that lists suite 1 alone answers no joiner
/// ([`a_joiner_gets_no_join_session_from_a_hub_whose_record_lists_suite_1_alone`]).
fn entry0_joinable() -> (SignedEntry, [u8; 32]) {
    let (cv1, _) = entry0();
    let Change::Birth(base) = cv1.body.change(&P).expect("a birth") else {
        panic!("cv1's entry 0 is a birth");
    };
    let mut st = *base;
    for h in &mut st.hubs {
        h.suites = k5p::wire::Suites::BOTH.byte();
    }
    for m in &mut st.members {
        m.suites = k5p::wire::Suites::BOTH.byte();
    }
    let tokens: Vec<(HybridSecret, [u8; 34])> = [0x61u8, 0x62]
        .iter()
        .map(|seed| {
            let k = HybridSecret::from_seed(&P, &[*seed; 32]).expect("a key pair");
            let mut record = [0u8; 34];
            record[0] = 1;
            record[1..33].copy_from_slice(&k.public().ed);
            (k, record)
        })
        .collect();
    let mut admin: Vec<[u8; 34]> = tokens.iter().map(|t| t.1).collect();
    admin.sort();
    st.admin = admin;
    // CV1's signer, the one `heartbeat` signs with.
    let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair");
    st.signer = signer.public().clone();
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
            let (k, _) = tokens.iter().find(|t| &t.1 == record).expect("a token");
            let sig = k.sign(b"", &digest, Rnd::fresh(&mut Os)).expect("signs");
            Approval::Indexed(i as u8, sig[..64].try_into().expect("64 bytes"))
        })
        .collect();
    let mut e = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    e.cosign = Some(
        signer
            .sign(b"k5r cosign", &e.cosign_object(), Rnd::fresh(&mut Os))
            .expect("signs"),
    );
    let id = e.body.entry_id(&P);
    (e, id)
}

/// One machine of the vectors' world: its static key (`static_keys`), its device seed
/// (`keys`), and so its `peer_id`.
struct Who {
    x25519: u8,
    mlkem: u8,
    device: u8,
}

const ALPHA: Who = Who {
    x25519: 0x36,
    mlkem: 0x46,
    device: 0x26,
};
const BRAVO: Who = Who {
    x25519: 0x37,
    mlkem: 0x47,
    device: 0x27,
};
const HUB: Who = Who {
    x25519: 0x3C,
    mlkem: 0x4C,
    device: 0x2C,
};

impl Who {
    fn peer_id(&self) -> PeerId {
        let dev = HybridSecret::from_seed(&P, &[self.device; 32]).expect("a key pair");
        k5control::state::peer_id(&P, dev.public())
    }

    fn key(&self) -> NodeKey {
        let mut k = NodeKey::generate().unwrap();
        k.peer_id = self.peer_id();
        k.static_secret = Zeroizing::new([self.x25519; 32]);
        k.kem_seed = Zeroizing::new([self.mlkem; 64]);
        k
    }
}

/// The system's generator, for the test signer's `rnd`.
struct Os;

impl k5control::sig::FreshBytes for Os {
    fn fill(&mut self, out: &mut [u8; 32]) {
        k5net_daemon::random::os_random(out).unwrap();
    }
}

/// The heartbeat the test signer (the active signer, generation 1) signs at `issued`.
fn heartbeat(network: [u8; 32], e0: &SignedEntry, issued: u64) -> Vec<u8> {
    let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair");
    let mut beat = Heartbeat {
        network_id: network,
        signer_gen: 1,
        issued,
        epoch: e0.body.epoch,
        head: e0.body.entry_id(&P),
        sig: Box::new([0; 3373]),
    };
    beat.sig = signer
        .sign(b"k5r heartbeat", &beat.signed_part(), Rnd::fresh(&mut Os))
        .expect("signs");
    beat.encode()
}

// ---------------------------------------------------------------------------------------
// The recording seam: each input, owned, with its instant and the node's effects.

#[derive(Clone, Debug)]
enum Owned {
    Start(Role, PeerId, Option<PeerId>),
    Tick,
    Up(PeerId, u32, SessionKind, (u64, [u8; 8]), Option<JoinFrom>),
    Down(PeerId, u32),
    Frame(PeerId, u32, u8, Vec<u8>),
    Read(ReadId, FileId, Result<Vec<u8>, Missing>),
    Written(WriteId, FileId),
    WriteFailed(WriteId, FileId, std::io::ErrorKind),
    Shutdown,
    /// An operator's command or a lent key (the rotation test's): recorded, and never
    /// replayed (a signature draws fresh bytes), so a world with one ends by
    /// [`Net::stop`], not [`Net::end`].
    NotReplayed(String),
}

impl Owned {
    fn of(i: &Input<'_>) -> Owned {
        match *i {
            Input::Start { role, me, next } => Owned::Start(role, me, next),
            Input::Tick => Owned::Tick,
            Input::SessionUp {
                peer,
                session,
                kind,
                roster,
                join,
            } => Owned::Up(peer, session, kind, roster, join),
            Input::SessionDown { peer, session } => Owned::Down(peer, session),
            Input::Frame {
                peer,
                session,
                ctype,
                body,
            } => Owned::Frame(peer, session, ctype, body.to_vec()),
            Input::Read { what, file, result } => {
                Owned::Read(what, file, result.map(<[u8]>::to_vec))
            }
            Input::Written { what, file } => Owned::Written(what, file),
            Input::WriteFailed { what, file, why } => Owned::WriteFailed(what, file, why),
            Input::Shutdown => Owned::Shutdown,
            Input::Command { id, ref cmd } => Owned::NotReplayed(format!("command {id} {cmd:?}")),
            Input::Imported { id, messages } => {
                Owned::NotReplayed(format!("import {id}: {} messages", messages.len()))
            }
            ref other => panic!("an input this test does not expect: {other:?}"),
        }
    }

    fn input(&self) -> Input<'_> {
        match self {
            Owned::Start(role, me, next) => Input::Start {
                role: *role,
                me: *me,
                next: *next,
            },
            Owned::Tick => Input::Tick,
            Owned::Up(peer, session, kind, roster, join) => Input::SessionUp {
                peer: *peer,
                session: *session,
                kind: *kind,
                roster: *roster,
                join: *join,
            },
            Owned::Down(peer, session) => Input::SessionDown {
                peer: *peer,
                session: *session,
            },
            Owned::Frame(peer, session, ctype, body) => Input::Frame {
                peer: *peer,
                session: *session,
                ctype: *ctype,
                body,
            },
            Owned::Read(what, file, result) => Input::Read {
                what: *what,
                file: *file,
                result: result.as_deref().map_err(|m| *m),
            },
            Owned::Written(what, file) => Input::Written {
                what: *what,
                file: *file,
            },
            Owned::WriteFailed(what, file, why) => Input::WriteFailed {
                what: *what,
                file: *file,
                why: *why,
            },
            Owned::Shutdown => Input::Shutdown,
            Owned::NotReplayed(what) => panic!("not replayed: {what}"),
        }
    }
}

type Trace = Arc<Mutex<Vec<(u64, Owned, Vec<String>)>>>;

/// Every effect as the daemon's trace writes it, bodies by their hash.
fn describe(effects: &[Effect]) -> Vec<String> {
    let hash = |b: &[u8]| k5net_daemon::hex::encode(&P.hash(&[b])[..8]);
    effects
        .iter()
        .map(|e| run::describe_effect(e, Some(&hash)))
        .collect()
}

/// The real node, recorded.
struct Recorded {
    node: k5node::Node,
    trace: Trace,
}

impl ControlNode for Recorded {
    fn handle<Q: Provider>(&mut self, p: &Q, now: Now, input: Input<'_>) -> Vec<Effect> {
        let owned = Owned::of(&input);
        let effects = self.node.handle(p, now, input);
        self.trace
            .lock()
            .unwrap()
            .push((now.ms, owned, describe(&effects)));
        effects
    }

    fn next_deadline(&self) -> Option<u64> {
        self.node.next_deadline()
    }

    fn sign<Q: Provider>(
        &mut self,
        p: &Q,
        now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        let effects = self.node.sign(p, now, key, fresh);
        self.trace.lock().unwrap().push((
            now.ms,
            Owned::NotReplayed("a lent key".into()),
            describe(&effects),
        ));
        effects
    }

    fn listed(&self, peer: &PeerId) -> Option<bool> {
        ControlNode::listed(&self.node, peer)
    }

    fn static_of(&self, peer: &PeerId) -> Option<Option<[u8; 32]>> {
        ControlNode::static_of(&self.node, peer)
    }
}

/// The trace replayed against a new node: the same effects for every input.
fn replay(name: &str, trace: &Trace) -> usize {
    let t = trace.lock().unwrap();
    let mut node = k5node::Node::new();
    for (n, (ms, input, want)) in t.iter().enumerate() {
        let got = describe(&node.handle(&P, Now { ms: *ms }, input.input()));
        assert_eq!(&got, want, "{name}: input {n} at {ms} ms ({input:?})");
    }
    t.len()
}

// ---------------------------------------------------------------------------------------
// The machines.

struct Machine {
    dp: Loop,
    /// The key file and device key its control thread signs and rotates with
    /// ([`Machine::with_keys`]); `None`: the loop keeps none.
    keys: Option<Arc<Mutex<KeyFile>>>,
    device: u8,
    id: PeerId,
    real: SocketAddr,
    virt: SocketAddr,
    dir: PathBuf,
    handle: Option<Handle>,
    trace: Trace,
    /// The `peer_id` of its next device key, given at its control thread's start.
    next: Option<PeerId>,
    /// Each status its control thread ended the process with (never the real exit).
    exits: Arc<Mutex<Vec<i32>>>,
}

fn scratch(name: &str) -> PathBuf {
    let mut n = [0u8; 8];
    k5net_daemon::random::os_random(&mut n).unwrap();
    std::env::temp_dir().join(format!(
        "k5net-test-real-{name}-{}",
        k5net_daemon::hex::encode(&n)
    ))
}

fn machine(who: &Who, hub: bool, virt: SocketAddr, network: [u8; 32]) -> Machine {
    machine_of(who.key(), who.device, hub, virt, network)
}

/// A machine whose loop runs with `key`.
fn machine_of(key: NodeKey, device: u8, hub: bool, virt: SocketAddr, network: [u8; 32]) -> Machine {
    let mut s = Settings::new(network, k5net_io::GroConfig::ALL);
    s.hub = hub;
    let dp = Dataplane::new(
        &key,
        s,
        FakeTun::default(),
        &["127.0.0.1:0".parse().unwrap()],
        Vec::new(),
        OsEntropy,
        0,
    )
    .unwrap();
    let real = dp.local_addrs()[0];
    Machine {
        dp,
        keys: None,
        device,
        id: key.peer_id,
        real,
        virt,
        dir: scratch(if hub { "hub" } else { "member" }),
        handle: None,
        trace: Arc::default(),
        next: None,
        exits: Arc::default(),
    }
}

impl Machine {
    /// The node's files: the roster's state, and `top` and `est` (with the heartbeat the
    /// `Top` file holds, if any).
    fn disk(&self, e0: &SignedEntry, top: u64, beat: Option<Vec<u8>>) {
        std::fs::create_dir_all(&self.dir).unwrap();
        let roster =
            k5roster::reroot::Machine::start(&P, vec![e0.clone()], None).expect("a roster");
        let write = |f: FileId, b: Vec<u8>| std::fs::write(self.dir.join(f.name()), b).unwrap();
        write(FileId::State, files::state(&P, &roster.saved()));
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

    /// Its key file (made from the same keys the loop was) and its device key, in its
    /// state directory, for the control thread to sign and rotate with: as the daemon
    /// runs it.
    fn with_keys(&mut self, who: &Who) {
        let dir = self.dir.join("keys");
        std::fs::create_dir_all(&dir).unwrap();
        let mut seed = vec![run::KEY_FILE_VERSION];
        seed.extend_from_slice(&[self.device; 32]);
        let path = dir.join(run::key_name(KeyKind::Device));
        std::fs::write(&path, seed).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        self.keys = Some(Arc::new(Mutex::new(KeyFile::new(&self.dir, who.key()))));
    }

    /// A next device key from the seed `seed` beside its device key
    /// (`keys/device-key-next`, as `k5net key --device --next` makes it); its `peer_id`.
    fn with_next_device_key(&self, seed: u8) -> PeerId {
        let mut bytes = vec![run::KEY_FILE_VERSION];
        bytes.extend_from_slice(&[seed; 32]);
        let path = self.dir.join("keys").join(run::NEXT_DEVICE_KEY);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let next = HybridSecret::from_seed(&P, &[seed; 32]).expect("a key pair");
        k5control::state::peer_id(&P, next.public())
    }

    /// The control thread with the real node, its plane this loop.
    fn start(&mut self, role: Role) {
        let mut s = run::Settings::new(self.dir.clone(), role, self.id);
        s.clock = Some(now);
        s.next_me = self.next;
        let exits = Arc::clone(&self.exits);
        s.exit = Arc::new(move |code| exits.lock().unwrap().push(code));
        if let Some(keys) = &self.keys {
            s.keys = Some(k5net_daemon::daemon::key_file_hook(
                Arc::clone(keys),
                Vec::new(),
            ));
            s.sign_dir = Some(self.dir.join("keys"));
        }
        let h = run::spawn(
            Recorded {
                node: k5node::Node::new(),
                trace: Arc::clone(&self.trace),
            },
            P,
            s,
        )
        .unwrap();
        self.dp.observer().set_node_inbox(h.inbox());
        assert!(h.plane_up(Box::new(self.dp.observer())));
        self.handle = Some(h);
    }
}

struct Net {
    h: Machine,
    a: Machine,
    b: Machine,
    _sinks: (UdpSocket, UdpSocket),
    sent: u64,
    now: u64,
    /// The hub's loop is not polled: what comes to it goes unread and unanswered.
    hub_quiet: bool,
    /// The network's id (its entry 0's).
    network: [u8; 32],
    /// The clock is this world's alone while it lives ([`ONE_WORLD`]); dropped last.
    _one: std::sync::MutexGuard<'static, ()>,
}

impl Net {
    /// The world of CV1's entry 0; the hub's `Top` file holds `beat` if given.
    fn new(beat: bool) -> Net {
        Net::of(beat, entry0())
    }

    /// The world of [`entry0_joinable`]: CV1's, with a hub a joiner can reach.
    fn joinable(beat: bool) -> Net {
        Net::of(beat, entry0_joinable())
    }

    fn of(beat: bool, world: (SignedEntry, [u8; 32])) -> Net {
        Net::made(beat, world, false, None)
    }

    /// The world of CV1's entry 0, with the heartbeat, and member A's control thread
    /// signing and rotating with its own key file and device key.
    fn with_keys() -> Net {
        Net::made(true, entry0(), true, None)
    }

    /// The world of [`entry0_joinable`] (whose approvers' keys the test holds), with the
    /// heartbeat, member A's control thread signing with its own key file and device
    /// key, and a next device key beside it (`device-key-next`, from the seed `next`),
    /// whose `peer_id` A's control thread is given at its start.
    fn with_next_device_key(next: u8) -> Net {
        Net::made(true, entry0_joinable(), true, Some(next))
    }

    fn made(
        beat: bool,
        (e0, network): (SignedEntry, [u8; 32]),
        keys: bool,
        next: Option<u8>,
    ) -> Net {
        // Taken before anything reads or moves the clock. A test that failed while it
        // held it poisoned it; the next world starts afresh all the same.
        let one = ONE_WORLD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hub_at: SocketAddr = "198.19.0.1:5000".parse().unwrap();
        let mut n = Net {
            h: machine(&HUB, true, hub_at, network),
            a: machine(&ALPHA, false, "198.19.0.21:4000".parse().unwrap(), network),
            b: machine(&BRAVO, false, "198.19.0.22:4000".parse().unwrap(), network),
            _sinks: (
                UdpSocket::bind("127.0.0.1:0").unwrap(),
                UdpSocket::bind("127.0.0.1:0").unwrap(),
            ),
            sent: 0,
            now: 0,
            hub_quiet: false,
            network,
            _one: one,
        };
        NOW.store(0, Ordering::Relaxed);
        let (ra, rb, rh) = (n.a.real, n.b.real, n.h.real);
        let (va, vb, vh) = (n.a.virt, n.b.virt, n.h.virt);
        let (sa, sb) = (
            n._sinks.0.local_addr().unwrap(),
            n._sinks.1.local_addr().unwrap(),
        );
        n.h.dp
            .set_address_map(vec![(rh, vh), (ra, va), (rb, vb)], 0);
        // The direct path is blocked: each member's packets for the other go to a sink.
        n.a.dp
            .set_address_map(vec![(ra, va), (rh, vh), (sa, vb)], 0);
        n.b.dp
            .set_address_map(vec![(rb, vb), (rh, vh), (sb, va)], 0);
        let held = beat.then(|| heartbeat(network, &e0, 1000));
        n.h.disk(&e0, if beat { 1000 } else { 900 }, held);
        n.a.disk(&e0, 900, None);
        n.b.disk(&e0, 900, None);
        if keys {
            n.a.with_keys(&ALPHA);
        }
        if let Some(seed) = next {
            n.a.next = Some(n.a.with_next_device_key(seed));
        }
        n.h.start(Role::Hub);
        n.a.start(Role::Member);
        n.b.start(Role::Member);
        n
    }

    /// The clock moves `ms`; a packet from A to B every 100 ms, by turns a TCP segment
    /// to port 22 (the roster's rule allows it: role 1 to anyone) and a UDP datagram to
    /// port 443 (no rule allows it); every loop polled.
    fn step(&mut self, ms: u64) {
        self.now += ms;
        NOW.store(self.now, Ordering::Relaxed);
        if self.now.is_multiple_of(100) {
            let n = self.now / 100;
            let allowed = n.is_multiple_of(2);
            let mut f = Flow::new(false, allowed, true);
            f.dport = if allowed { 22 } else { 443 };
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(n as u16, 0, 0, &[0x5A; 100], false));
            self.a.dp.tun_mut().input.push_back(r);
            self.sent += 1;
        }
        for _ in 0..3 {
            if !self.hub_quiet {
                self.h.dp.poll(self.now).unwrap();
            }
            self.a.dp.poll(self.now).unwrap();
            self.b.dp.poll(self.now).unwrap();
            std::thread::sleep(Duration::from_micros(50));
        }
        std::thread::yield_now();
    }

    /// Steps 1 ms at a time until `f` holds: at most `secs` of the clock and 120 s of the
    /// wall, else a failure that says what was waited for.
    fn until(&mut self, what: &str, secs: u64, mut f: impl FnMut(&mut Net) -> bool) {
        let (until, t0) = (self.now + secs * 1_000, Instant::now());
        while !f(self) {
            if self.now >= until || t0.elapsed() >= Duration::from_secs(120) {
                let kinds = |l: &Loop, p: &PeerId| -> Vec<(Slot, Option<(u32, Kind)>)> {
                    Slot::ALL
                        .iter()
                        .map(|s| (*s, l.endpoint().session(p, *s)))
                        .filter(|x| x.1.is_some())
                        .collect()
                };
                panic!(
                    "timed out at {} ms: {what}\nA {:?}\nB {:?}\nH {:?}\nA's sessions with H {:?}; \
                     A's with B {:?}\nA's node {:?}\nB's node {:?}\nH's node {:?}\nA's effects {:?}",
                    self.now,
                    self.a.dp.stats(),
                    self.b.dp.stats(),
                    self.h.dp.stats(),
                    kinds(&self.a.dp, &self.h.id),
                    kinds(&self.a.dp, &self.b.id),
                    self.a.handle.as_ref().map(|h| run::summary(&h.view())),
                    self.b.handle.as_ref().map(|h| run::summary(&h.view())),
                    self.h.handle.as_ref().map(|h| run::summary(&h.view())),
                    self.a
                        .trace
                        .lock()
                        .unwrap()
                        .iter()
                        .flat_map(|(_, _, e)| e.clone())
                        .filter(|e| e.starts_with("admit"))
                        .collect::<Vec<_>>(),
                );
            }
            self.step(1);
        }
    }

    /// When `m`'s node first admitted `peer` with this lease (both kinds of path), if it
    /// has: the instant of the input it answered.
    fn admitted_at(m: &Machine, peer: &PeerId, leased: bool) -> Option<u64> {
        Self::admitted(m, peer, leased).map(|(_, ms)| ms)
    }

    /// The same, as (the input's place in the node's trace, its instant). Two inputs can
    /// share a millisecond of the virtual clock (the control thread runs on the wall's
    /// time while the clock moves only when the test steps it), so an order between them
    /// is read from the trace's place, never from the instant.
    fn admitted(m: &Machine, peer: &PeerId, leased: bool) -> Option<(usize, u64)> {
        let want = format!("admit peer={}", k5net_daemon::hex::encode(peer));
        let lease = if leased {
            "direct=true relayed=true"
        } else {
            "direct=false relayed=false"
        };
        m.trace
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .find_map(|(n, (ms, _, effects))| {
                effects
                    .iter()
                    .any(|e| e.starts_with(&want) && e.contains(lease))
                    .then_some((n, *ms))
            })
    }

    fn normal(l: &Loop, peer: &PeerId) -> bool {
        Slot::ALL
            .iter()
            .any(|s| matches!(l.endpoint().session(peer, *s), Some((_, Kind::Normal))))
    }

    /// Each control thread stopped, with no replay: for a world in which a key was lent
    /// or an operator's command given ([`Owned::NotReplayed`]).
    fn stop(mut self) {
        for m in [&mut self.h, &mut self.a, &mut self.b] {
            m.handle.take().unwrap().shutdown();
            let _ = std::fs::remove_dir_all(&m.dir);
        }
    }

    /// Each control thread stopped, and its trace replayed against a new node.
    fn end(mut self) {
        for (name, m) in [("hub", &mut self.h), ("A", &mut self.a), ("B", &mut self.b)] {
            m.handle.take().unwrap().shutdown();
            let inputs = replay(name, &m.trace);
            eprintln!("{name}: {inputs} inputs replayed, the same effects");
            assert!(inputs > 0);
            let _ = std::fs::remove_dir_all(&m.dir);
        }
    }
}

#[test]
fn without_a_heartbeat_nothing_moves_between_members() {
    let mut n = Net::new(false);
    let (a_id, b_id, h_id) = (n.a.id, n.b.id, n.h.id);
    n.until(
        "both members ready with normal sessions with the hub",
        30,
        |n| {
            n.a.handle.as_ref().unwrap().view().ready
                && n.b.handle.as_ref().unwrap().view().ready
                && Net::normal(&n.a.dp, &h_id)
                && Net::normal(&n.b.dp, &h_id)
        },
    );
    // Each member's node admits the other with no lease: no heartbeat since the start.
    assert!(Net::admitted_at(&n.a, &b_id, false).is_some());
    assert!(Net::admitted_at(&n.b, &a_id, false).is_some());
    let t = n.now + 20_000;
    n.until("20 s of A sending to B", 25, |n| n.now >= t);
    assert!(n.sent >= 200, "A sent {}", n.sent);
    assert!(
        n.b.dp.tun_mut().take().is_empty(),
        "nothing reached B's tunnel"
    );
    // The rules are applied all the same: A's UDP to port 443 is refused at A.
    let refused = n.a.dp.observer().policy_view();
    assert!(refused.given && refused.on);
    assert!(
        refused
            .refusals
            .iter()
            .any(|r| r.peer == b_id && r.proto == 17 && r.reason == Reason::NoRule),
        "A's refusal log: {:?}",
        refused.refusals
    );
    assert!(!Net::normal(&n.a.dp, &b_id), "no normal session A to B");
    assert_eq!(Net::admitted_at(&n.a, &b_id, true), None);
    n.end();
}

#[test]
fn the_heartbeat_the_hub_saved_leases_the_members_and_data_moves() {
    let mut n = Net::new(true);
    let (a_id, b_id) = (n.a.id, n.b.id);
    let mut first = None;
    let mut got: Vec<Vec<u8>> = Vec::new();
    n.until("a packet from A at B's tunnel", 180, |n| {
        let now = n.b.dp.tun_mut().take();
        if !now.is_empty() && first.is_none() {
            // The instant, and how far each node's trace had got when it was seen.
            let len = |m: &Machine| m.trace.lock().unwrap().len();
            first = Some((n.now, len(&n.a), len(&n.b)));
        }
        got.extend(now);
        first.is_some()
    });
    let (first, a_len, b_len) = first.unwrap();
    // 10 s more of both kinds: every TCP segment to 22 that crossed reached B, and no UDP
    // datagram to 443 ever did; A's sender was told of each refusal (10 a second at most).
    let t = n.now + 10_000;
    // What A's tunnel holds from before: its refusals began at the start (the rules are
    // applied with no lease too), so they are not this window's (a gate run's
    // stress: 116 to 123 "in 10 s" when the first packet came late).
    let before = n.a.dp.tun_mut().take_raw().len();
    let mut icmp = 0;
    n.until("10 s more of A sending", 12, |n| {
        got.extend(n.b.dp.tun_mut().take());
        icmp +=
            n.a.dp
                .tun_mut()
                .take_raw()
                .iter()
                .filter(|p| p.len() >= 28 && p[9] == 1 && p[20] == 3 && p[21] == 13)
                .count();
        n.now >= t
    });
    let (tcp22, other): (Vec<_>, Vec<_>) = got
        .iter()
        .partition(|p| p[9] == 6 && u16::from_be_bytes([p[22], p[23]]) == 22);
    assert!(
        other.is_empty(),
        "only TCP to 22 reaches B: {} others",
        other.len()
    );
    assert!(tcp22.len() >= 45, "TCP to 22 at B: {}", tcp22.len());
    let v = n.a.dp.observer().policy_view();
    let refused_udp = v
        .refusals
        .iter()
        .filter(|r| {
            r.peer == b_id
                && r.proto == 17
                && r.ports == (40000, 443)
                && r.dir == Dir::Out
                && r.reason == Reason::NoRule
        })
        .count();
    assert!(refused_udp >= 30, "A's refusals of UDP 443: {refused_udp}");
    assert!(
        (40..=110).contains(&icmp),
        "A's sender told of its refusals, 10 a second at most: {icmp} in 10 s (the first \
         packet at {first} ms; {before} packets at A's tunnel before the window)"
    );
    assert_eq!(
        n.b.dp
            .observer()
            .policy_view()
            .counts
            .iter()
            .map(|(_, c)| c.dropped())
            .sum::<u64>(),
        0,
        "B refused nothing: A's own check stopped every UDP datagram"
    );
    eprintln!(
        "POLICY TCP 22 at B {}, UDP 443 at B 0; A refused {} (recorded {}), told its sender          {icmp} times in 10 s; A's rules: {:?}",
        tcp22.len(),
        v.counts.iter().map(|(_, c)| c.dropped()).sum::<u64>(),
        v.recorded,
        v.rules
    );
    let (a_place, a_leased) = Net::admitted(&n.a, &b_id, true).expect("A's node leased B");
    let (b_place, b_leased) = Net::admitted(&n.b, &a_id, true).expect("B's node leased A");
    eprintln!(
        "A leased B at {a_leased} ms (input {a_place}), B leased A at {b_leased} ms (input \
         {b_place}), first packet at {first} ms (A's trace then {a_len} inputs, B's {b_len})"
    );
    // By the traces' order: each node's lease was in its trace (its input answered, the
    // `Admit` given just after) when the first packet was seen at B's tunnel. A packet
    // that moved before either lease finds that lease's input not yet traced.
    assert!(
        a_place < a_len && b_place < b_len,
        "data moved only once both nodes gave the lease (by the traces' order)"
    );
    // And by the clock, which is this world's alone (`ONE_WORLD`): a node reads the
    // instant before it answers an input and acts on the answer after, so no lease is
    // stamped later than a packet it let through. At or after: they can fall in one
    // millisecond.
    assert!(
        first >= a_leased && first >= b_leased,
        "data moved only once both nodes gave the lease (by the clock)"
    );
    // Before the lease, each node admitted the other with none (no heartbeat since its
    // start), and the lease reached k5-p: the session between them is normal.
    let (leased_at, _) = Net::admitted(&n.a, &b_id, true).expect("A's node leased B");
    let want = format!("admit peer={}", k5net_daemon::hex::encode(&b_id));
    let mut admits = Vec::new();
    for (i, (ms, _, effects)) in n.a.trace.lock().unwrap().iter().enumerate() {
        for e in effects.iter().filter(|e| e.starts_with(&want)) {
            admits.push((i, *ms, e.contains("direct=true")));
        }
    }
    assert!(
        Net::admitted(&n.a, &b_id, false).is_some_and(|(n, _)| n < leased_at),
        "A's node admitted B with no lease before it leased B (by the trace's order); \
         A's admits of B (place, ms, leased): {admits:?}"
    );
    assert!(Net::normal(&n.a.dp, &b_id) && Net::normal(&n.b.dp, &a_id));
    // Each member accepted the hub's heartbeat and saved it (its `Top` write).
    for m in [&n.a, &n.b] {
        assert!(
            m.trace.lock().unwrap().iter().any(|(_, i, e)| matches!(
                i,
                Owned::Frame(_, _, 0x13, _)
            ) && e
                .iter()
                .any(|x| x.contains("file=top"))),
            "a heartbeat taken and saved"
        );
    }
    n.end();
}

/// Interface v2.6, the daemon's half: a join session through the real daemon (the hub's
/// data loop and its control thread with the real node) reaches the hub's node with the
/// joiner's bound static key (`Endpoint::invite_bound_to`) and the address and port its
/// CONF came from, and every other session with `None`. The joiner is a machine outside
/// the roster with a data loop of its own, told `JoinThrough` as its node would tell it;
/// the hub holds the invite as an `Invite` effect makes it hold one.
/// The test signer's heartbeat handed to `to`'s node as a `HEARTBEAT` frame from `from`
/// on `to`'s current normal session with `from`: how it reaches a machine when it comes
/// after that session is up (control §6.2: each machine hands the newest heartbeat it
/// holds to its sessions; the hub here holds none at the start). Through the node's own
/// inbox, the way the data loop gives it every control frame. The length of `to`'s trace
/// just before, so what the node did in answer is after that place.
fn hand_heartbeat(to: &Machine, from: &PeerId, beat: &[u8]) -> usize {
    let Some((session, Kind::Normal)) = to.dp.endpoint().session(from, Slot::Current) else {
        panic!("no normal session to hand the heartbeat on")
    };
    let (ctype, body) = k5control::frames::Frame::Heartbeat(beat.to_vec()).encode();
    let before = to.trace.lock().unwrap().len();
    assert!(
        to.handle
            .as_ref()
            .unwrap()
            .inbox()
            .frame(*from, session, ctype, body),
        "the node's inbox took the heartbeat"
    );
    before
}

/// Job 72c: the heartbeat comes LATE, so "no data before both leases" is a claim that can
/// fail. No machine holds a heartbeat at the start (every `top` 900): the members' sessions
/// with the hub come up, each node admits the other member with no lease, and A sends to
/// B all along (a packet every 100 ms). 5 s later the signer's heartbeat reaches A alone
/// (handed on its session with the hub); 5 s after that, the hub, which passes it on to B
/// (its first run showed the hub does: B leased 40 ms after the hub had it). Nothing may
/// reach B's tunnel before both nodes leased the other, by the traces' order: each lease's
/// input already in its node's trace when the first packet is seen. Each lease came after
/// its heartbeat, so the order is live: a data loop that lets data move before its node's
/// lease (job 72c's mutant) is caught here, by this order check.
#[test]
fn a_heartbeat_that_comes_late_moves_no_data_before_both_leases() {
    let mut n = Net::new(false);
    let (h_id, a_id, b_id) = (n.h.id, n.a.id, n.b.id);
    let (e0, network) = entry0();
    let beat = heartbeat(network, &e0, 1000);
    // B's tunnel watched all along: the first packet's instant, and each member's trace
    // length then.
    let mut first: Option<(u64, usize, usize)> = None;
    let watch = |n: &mut Net, first: &mut Option<(u64, usize, usize)>| {
        if !n.b.dp.tun_mut().take().is_empty() && first.is_none() {
            let len = |m: &Machine| m.trace.lock().unwrap().len();
            *first = Some((n.now, len(&n.a), len(&n.b)));
        }
    };
    n.until("both members' normal sessions with the hub", 30, |n| {
        watch(n, &mut first);
        Net::normal(&n.a.dp, &h_id)
            && Net::normal(&n.b.dp, &h_id)
            && Net::normal(&n.h.dp, &a_id)
            && Net::normal(&n.h.dp, &b_id)
    });
    let t = n.now + 5_000;
    n.until("5 s of A sending with no heartbeat anywhere", 6, |n| {
        watch(n, &mut first);
        n.now >= t
    });
    // The heartbeat reaches A alone.
    let a_handed_at = n.now;
    let a_before = hand_heartbeat(&n.a, &h_id, &beat);
    let t = n.now + 5_000;
    n.until("5 s with A's heartbeat and none at the hub or B", 6, |n| {
        watch(n, &mut first);
        n.now >= t
    });
    // Then the hub (from A's side of their session), which passes it on to B.
    let b_handed_at = n.now;
    let b_before = n.b.trace.lock().unwrap().len();
    hand_heartbeat(&n.h, &a_id, &beat);
    n.until("a packet from A at B's tunnel", 60, |n| {
        watch(n, &mut first);
        first.is_some()
    });
    let (first, a_len, b_len) = first.unwrap();
    let a_lease = Net::admitted(&n.a, &b_id, true);
    let b_lease = Net::admitted(&n.b, &a_id, true);
    eprintln!(
        "LATE heartbeat at A {a_handed_at} ms (trace {a_before}), at the hub {b_handed_at} ms \
         (B's trace {b_before}); A's lease of B {a_lease:?}, B's of A {b_lease:?}; first packet \
         at {first} ms (A's trace then {a_len} inputs, B's {b_len})"
    );
    // The order, by the traces: both leases were given before the first packet was seen.
    let ordered = |lease: Option<(usize, u64)>, len: usize| lease.is_some_and(|(p, _)| p < len);
    assert!(
        ordered(a_lease, a_len) && ordered(b_lease, b_len),
        "no data before both leases (by the traces' order): first packet at {first} ms, \
         A's trace then {a_len} and its lease {a_lease:?}, B's {b_len} and {b_lease:?}"
    );
    // The claim was live: each lease was its node's answer to the late heartbeat, after it
    // was handed (no lease before), and the first packet came after B's heartbeat.
    let (a_place, _) = a_lease.expect("A's node leased B");
    let (b_place, _) = b_lease.expect("B's node leased A");
    assert!(
        a_place >= a_before && b_place >= b_before,
        "the leases came with the late heartbeat: A's at {a_place} (handed at {a_before}), \
         B's at {b_place} (the hub's handed with B's trace at {b_before})"
    );
    assert!(
        first >= b_handed_at,
        "{first} ms before the hub's heartbeat at {b_handed_at} ms"
    );
    assert!(Net::normal(&n.a.dp, &b_id) && Net::normal(&n.b.dp, &a_id));
    n.end();
}

#[test]
fn a_join_session_reaches_the_hubs_node_with_the_joiners_key_and_address() {
    let mut n = Net::joinable(true);
    let h_id = n.h.id;
    n.until("both members' normal sessions with the hub", 30, |n| {
        Net::normal(&n.a.dp, &h_id) && Net::normal(&n.b.dp, &h_id)
    });
    // The joiner, at an address of its own, which the hub sees it at.
    let jkey = NodeKey::generate().unwrap();
    let joiner_static = jkey.static_public(&P);
    let network = n.network;
    let mut j = Dataplane::new(
        &jkey,
        Settings::new(network, k5net_io::GroConfig::ALL),
        FakeTun::default(),
        &["127.0.0.1:0".parse().unwrap()],
        Vec::new(),
        OsEntropy,
        n.now,
    )
    .unwrap();
    let rj = j.local_addrs()[0];
    let vj: SocketAddr = "198.19.0.31:4100".parse().unwrap();
    let (rh, vh) = (n.h.real, n.h.virt);
    j.set_address_map(vec![(rj, vj), (rh, vh)], n.now);
    let (ra, rb, va, vb) = (n.a.real, n.b.real, n.a.virt, n.b.virt);
    n.h.dp
        .set_address_map(vec![(rh, vh), (ra, va), (rb, vb), (rj, vj)], n.now);
    // The invite, at the hub and at the joiner.
    let invite_id = [0x6A; 8];
    let psk = Zeroizing::new([0x6B; 32]);
    n.h.dp.observer().invite(&invite_id, &psk);
    let hub_static = HUB.key().static_public(&P);
    let std::net::IpAddr::V4(hub_ip) = vh.ip() else {
        unreachable!()
    };
    j.observer().join_through(
        &hub_static,
        &HubAddr {
            addr4: hub_ip.octets(),
            port4: vh.port(),
            addr6: [0; 16],
            port6: 0,
        },
        &invite_id,
        &psk,
        n.now,
    );
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&invite_id);
    let joined = |t: &Trace| -> Vec<(SessionKind, Option<JoinFrom>)> {
        t.lock()
            .unwrap()
            .iter()
            .filter_map(|(_, i, _)| match i {
                Owned::Up(p, _, kind, _, join) if *p == principal => Some((*kind, *join)),
                _ => None,
            })
            .collect()
    };
    let wall = Instant::now();
    while joined(&n.h.trace).is_empty() {
        assert!(
            n.now < 120_000 && wall.elapsed() < Duration::from_secs(120),
            "no join session at the hub's node by {} ms: the joiner {:?}; the hub {:?}",
            n.now,
            j.stats(),
            n.h.dp.stats()
        );
        n.step(1);
        j.poll(n.now).unwrap();
    }
    let ups = joined(&n.h.trace);
    let want = JoinFrom {
        static_key: joiner_static,
        addr: std::net::Ipv4Addr::new(198, 19, 0, 31)
            .to_ipv6_mapped()
            .octets(),
        port: 4100,
    };
    eprintln!("JOIN the hub's node was told {ups:?}");
    assert_eq!(
        ups,
        vec![(SessionKind::Join, Some(want))],
        "one join session, with the joiner's bound key and the address and port it came from"
    );
    // Every other session the hub's node heard of came with None.
    let others: Vec<_> =
        n.h.trace
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(_, i, _)| match i {
                Owned::Up(p, _, kind, _, join) if *p != principal => Some((*kind, join.is_some())),
                _ => None,
            })
            .collect();
    assert!(!others.is_empty() && others.iter().all(|(k, j)| *k != SessionKind::Join && !j));
    assert_eq!(n.h.dp.observer().node_counts().join_unbound, 0);
    n.end();
}

/// CV1 as it is: the hub's record lists suite 1 alone (a reader takes it; no machine
/// writes it, control §3.3). The hub's node says so (`OwnSuites(1)`), and a joiner,
/// whose join handshakes are in suite 2 until its hub's list comes (K5P §4.9), gets no
/// join session: its INIT in suite 2 is dropped at §4.1's step 1, unanswered.
#[test]
fn a_joiner_gets_no_join_session_from_a_hub_whose_record_lists_suite_1_alone() {
    let mut n = Net::new(true);
    let h_id = n.h.id;
    n.until("both members' normal sessions with the hub", 30, |n| {
        Net::normal(&n.a.dp, &h_id) && Net::normal(&n.b.dp, &h_id)
    });
    assert_eq!(
        n.h.dp.observer().suites().byte(),
        1,
        "the hub lists CV1's 1"
    );
    let jkey = NodeKey::generate().unwrap();
    let network = n.network;
    let mut j = Dataplane::new(
        &jkey,
        Settings::new(network, k5net_io::GroConfig::ALL),
        FakeTun::default(),
        &["127.0.0.1:0".parse().unwrap()],
        Vec::new(),
        OsEntropy,
        n.now,
    )
    .unwrap();
    let rj = j.local_addrs()[0];
    let vj: SocketAddr = "198.19.0.33:4100".parse().unwrap();
    let (rh, vh) = (n.h.real, n.h.virt);
    j.set_address_map(vec![(rj, vj), (rh, vh)], n.now);
    let (ra, rb, va, vb) = (n.a.real, n.b.real, n.a.virt, n.b.virt);
    n.h.dp
        .set_address_map(vec![(rh, vh), (ra, va), (rb, vb), (rj, vj)], n.now);
    let invite_id = [0x8A; 8];
    let psk = Zeroizing::new([0x8B; 32]);
    n.h.dp.observer().invite(&invite_id, &psk);
    let std::net::IpAddr::V4(hub_ip) = vh.ip() else {
        unreachable!()
    };
    j.observer().join_through(
        &HUB.key().static_public(&P),
        &HubAddr {
            addr4: hub_ip.octets(),
            port4: vh.port(),
            addr6: [0; 16],
            port6: 0,
        },
        &invite_id,
        &psk,
        n.now,
    );
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&invite_id);
    // The joiner's side: suite 2, which the hub does not list.
    assert_eq!(
        j.observer().suite_with(&principal),
        Some(Some(k5p::wire::Suite::ChaChaPoly))
    );
    let dropped = n.h.dp.observer().endpoint_counters().dropped;
    for _ in 0..10_000 {
        n.step(1);
        j.poll(n.now).unwrap();
    }
    let ups =
        n.h.trace
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, i, _)| matches!(i, Owned::Up(p, ..) if *p == principal))
            .count();
    assert_eq!(ups, 0, "no join session at the hub's node");
    assert!(
        j.endpoint().session(&principal, Slot::Current).is_none(),
        "none at the joiner"
    );
    assert!(
        n.h.dp.observer().endpoint_counters().dropped > dropped,
        "the joiner's INITs reached the hub and were dropped"
    );
    n.end();
}

/// K5P §4.9 (draft 60) at a hub, through the real daemon: `InviteOver`
/// while the invite's join session is up tells k5-p the invite takes no new join
/// handshake (`end_invite`) and keeps the session. A join handshake under way when the
/// invite ends (its INIT answered before, its CONF arriving after) makes no session; a
/// new INIT on the ended invite is dropped and makes none; the session still carries
/// frames both ways; and at the session's end `remove_join` erases the invite and the
/// principal's entry.
#[test]
fn an_ended_invite_takes_no_new_join_handshake_and_keeps_its_session() {
    let mut n = Net::joinable(true);
    let h_id = n.h.id;
    n.until("both members' normal sessions with the hub", 30, |n| {
        Net::normal(&n.a.dp, &h_id) && Net::normal(&n.b.dp, &h_id)
    });
    let jkey = NodeKey::generate().unwrap();
    let network = n.network;
    let mut j = Dataplane::new(
        &jkey,
        Settings::new(network, k5net_io::GroConfig::ALL),
        FakeTun::default(),
        &["127.0.0.1:0".parse().unwrap()],
        Vec::new(),
        OsEntropy,
        n.now,
    )
    .unwrap();
    let rj = j.local_addrs()[0];
    let vj: SocketAddr = "198.19.0.32:4100".parse().unwrap();
    let (rh, vh) = (n.h.real, n.h.virt);
    j.set_address_map(vec![(rj, vj), (rh, vh)], n.now);
    let (ra, rb, va, vb) = (n.a.real, n.b.real, n.a.virt, n.b.virt);
    n.h.dp
        .set_address_map(vec![(rh, vh), (ra, va), (rb, vb), (rj, vj)], n.now);
    let invite_id = [0x7A; 8];
    let psk = Zeroizing::new([0x7B; 32]);
    n.h.dp.observer().invite(&invite_id, &psk);
    let hub_static = HUB.key().static_public(&P);
    let std::net::IpAddr::V4(hub_ip) = vh.ip() else {
        unreachable!()
    };
    j.observer().join_through(
        &hub_static,
        &HubAddr {
            addr4: hub_ip.octets(),
            port4: vh.port(),
            addr6: [0; 16],
            port6: 0,
        },
        &invite_id,
        &psk,
        n.now,
    );
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&invite_id);
    let ups = |t: &Trace| -> usize {
        t.lock()
            .unwrap()
            .iter()
            .filter(|(_, i, _)| matches!(i, Owned::Up(p, ..) if *p == principal))
            .count()
    };
    let frames = |t: &Trace| -> usize {
        t.lock()
            .unwrap()
            .iter()
            .filter(|(_, i, _)| matches!(i, Owned::Frame(p, ..) if *p == principal))
            .count()
    };
    // Steps the world and the joiner `ms` at a time until `f` holds, at most `secs` of
    // the clock.
    fn run(
        n: &mut Net,
        j: &mut Loop,
        ms: u64,
        secs: u64,
        what: &str,
        f: &dyn Fn(&Net, &Loop) -> bool,
    ) {
        let (until, wall) = (n.now + secs * 1_000, Instant::now());
        while !f(n, j) {
            assert!(
                n.now < until && wall.elapsed() < Duration::from_secs(120),
                "{what}: not by {} ms; the joiner {:?}; the hub {:?}",
                n.now,
                j.stats(),
                n.h.dp.stats()
            );
            n.step(ms);
            j.poll(n.now).unwrap();
        }
    }
    // The hub's answers to an INIT: a RESP, whole or in fragments (K5P §4.8, on a path
    // marked small); the joiner's starts: an INIT, whole or in fragments, or a cookie
    // request.
    fn answers(n: &Net) -> u64 {
        let s = n.h.dp.stats();
        s.out_resp + s.out_fragments
    }
    fn sends(j: &Loop) -> u64 {
        let s = j.stats();
        s.out_init + s.out_fragments + s.out_cookie_request
    }
    let h_trace = Arc::clone(&n.h.trace);
    run(
        &mut n,
        &mut j,
        1,
        60,
        "the join session at the hub",
        &|_, _| ups(&h_trace) == 1,
    );
    let started = n.now;
    // A join handshake under way: the joiner's INIT, answered by the hub while the invite
    // is live (the joiner not polled meanwhile, so its CONF has not gone).
    // (The joiner is polled until the hub's RESP is sent, for a cookie the hub may ask
    // first, and not after it.)
    let resp = answers(&n);
    j.connect_by_hand(&principal, n.now).unwrap();
    let wall = Instant::now();
    loop {
        n.step(1);
        if answers(&n) > resp {
            break;
        }
        assert!(
            wall.elapsed() < Duration::from_secs(10),
            "the hub never answered the INIT: the joiner {:?}; the hub {:?} {:?}",
            j.stats(),
            n.h.dp.stats(),
            n.h.dp.observer().endpoint_counters()
        );
        j.poll(n.now).unwrap();
    }
    // The invite ends.
    n.h.dp.observer().invite_over(&invite_id);
    let c = n.h.dp.observer().node_counts();
    assert_eq!((c.invites_ended_open, c.invites_held_open), (1, 1));
    assert!(
        n.h.dp.endpoint().invite_bound_to(&invite_id).is_some(),
        "still a principal"
    );
    // Its CONF arrives after: dropped, no session.
    let (conf, dropped) = (
        j.stats().out_conf,
        n.h.dp.observer().endpoint_counters().dropped,
    );
    run(&mut n, &mut j, 1, 10, "the joiner's CONF", &|_, j| {
        j.stats().out_conf > conf
    });
    for _ in 0..300 {
        n.step(1);
        j.poll(n.now).unwrap();
    }
    assert_eq!(
        ups(&h_trace),
        1,
        "a CONF on the ended invite made a session"
    );
    assert!(
        n.h.dp.observer().endpoint_counters().dropped > dropped,
        "the CONF was dropped"
    );
    // A new INIT on it, once the joiner's handshake gave up: not answered.
    for _ in 0..600 {
        n.step(10);
        j.poll(n.now).unwrap();
    }
    let (init, dropped) = (sends(&j), n.h.dp.observer().endpoint_counters().dropped);
    j.connect_by_hand(&principal, n.now).unwrap();
    run(&mut n, &mut j, 1, 10, "the joiner's INIT", &|_, j| {
        sends(j) > init
    });
    for _ in 0..300 {
        n.step(1);
        j.poll(n.now).unwrap();
    }
    // (The hub's own counters of RESPs also count its answers to the members' rekeys:
    // the join session's count at its node is what tells.)
    assert_eq!(
        ups(&h_trace),
        1,
        "an INIT on the ended invite made a session"
    );
    assert!(
        n.h.dp.observer().endpoint_counters().dropped > dropped,
        "the INIT was dropped"
    );
    // The session carries frames both ways.
    let ignored = j.stats().control_ignored;
    n.h.dp
        .observer()
        .send(&principal, 0x24, &[2], n.now)
        .expect("the hub's frame on the join session");
    // (Each frame of a join session goes one way, and before `J_DONE` the joiner sends
    // only `J_HELLO` and `J_REVEAL`: K5P §4.9, draft 61.)
    let before = frames(&h_trace);
    j.observer()
        .send(&principal, 0x22, &[0; 32], n.now)
        .expect("the joiner's frame on the join session");
    run(&mut n, &mut j, 1, 10, "a frame each way", &|_, j| {
        j.stats().control_ignored > ignored && frames(&h_trace) > before
    });
    // At 180 s the session ends at the hub (the joiner's rekey at 120 s, if it made one,
    // made no new session), and with it the invite (`remove_join`) and the principal's
    // entry.
    run(
        &mut n,
        &mut j,
        10,
        200,
        "the join session's end at the hub",
        &|n, _| {
            !Slot::ALL
                .iter()
                .any(|s| n.h.dp.endpoint().session(&principal, *s).is_some())
        },
    );
    assert!(
        n.now - started >= 120_000,
        "ended at {} ms",
        n.now - started
    );
    assert_eq!(ups(&h_trace), 1, "a join session after the invite ended");
    for _ in 0..10 {
        n.step(1);
    }
    assert!(
        n.h.dp.endpoint().invite_bound_to(&invite_id).is_none(),
        "remove_join erased it"
    );
    assert!(
        !n.h.dp.observer().has_peer(&principal),
        "the principal's entry went"
    );
    n.end();
}

/// Job 72e: interface v2.15's `Effect::Handshake` through real daemons (control §7,
/// "Back through the door", rule 2). B is suspended (the reference's notice n1 of CV6,
/// against B, which a machine at entry 0 acts on), and the hub goes quiet (what reaches
/// it is unread). The hub's `HEAD` naming a head B does not hold makes B's node ask for a
/// handshake with the hub, and B's daemon makes one ordinary start: one INIT at once. A
/// `HEAD` naming another head while that attempt is under way, and one after it was given
/// up (K5P §9.1's back-off), each ask again, and neither sends an INIT.
#[test]
fn behind_the_door_a_new_head_starts_one_handshake_and_the_back_off_holds_the_next() {
    let mut n = Net::new(false);
    let (hid, bid) = (n.h.id, n.b.id);
    n.until("B's session with the hub", 30, |n| {
        Net::normal(&n.b.dp, &hid)
    });
    let session = |l: &Loop| {
        Slot::ALL
            .iter()
            .find_map(|s| match l.endpoint().session(&hid, *s) {
                Some((i, Kind::Normal)) => Some(i),
                _ => None,
            })
            .expect("B's session with the hub")
    };
    let s = session(&n.b.dp);
    let give = |n: &Net, ctype: u8, body: Vec<u8>| {
        assert!(
            n.b.handle
                .as_ref()
                .unwrap()
                .inbox()
                .frame(hid, s, ctype, body)
        );
    };
    // The notice against B, from the reference's world (the one entry 0 here names).
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/control/ref/tier1/cv6.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let n1 = unhex(&field(&text, "notice"));
    let notice = k5control::objects::Notice::decode(&n1).expect("n1");
    assert_eq!((notice.peer_id, notice.network_id), (bid, entry0().1));
    give(&n, 0x15, n1);
    n.until("B's node says B is suspended", 5, |n| {
        n.b.handle.as_ref().unwrap().view().suspended
    });
    n.hub_quiet = true;
    // What B sent that is a handshake: INITs whole, INIT fragments, cookie requests.
    let sent = |l: &Loop| {
        let s = l.stats();
        (s.out_init, s.out_fragments, s.out_cookie_request)
    };
    let counts = |n: &Net| {
        let c = n.b.dp.observer().node_counts();
        (c.handshakes_asked, c.handshakes_held)
    };
    let head = |h: u8| {
        let (ctype, body) = k5control::frames::Frame::Head {
            epoch: 0,
            head: [h; 32],
            reroot: entry0().1,
            est: 0,
            top: 0,
            frozen: false,
        }
        .encode();
        assert_eq!(ctype, 0x10);
        body
    };
    let s0 = sent(&n.b.dp);
    assert_eq!(counts(&n), (0, 0));
    // A head B does not hold: one INIT at once. In this world an INIT goes in two
    // fragments (K5P §4.8), as B's first ones did.
    give(&n, 0x10, head(0xA1));
    let t0 = n.now;
    n.until("B's handshake", 1, |n| counts(n).0 == 1);
    assert_eq!(counts(&n), (1, 0), "started, not held");
    let s1 = sent(&n.b.dp);
    assert_eq!(s1, (s0.0, s0.1 + 2, s0.2), "one INIT at once");
    // Another head while that attempt is under way: asked, held, nothing sent.
    give(&n, 0x10, head(0xA2));
    n.until("B's second ask", 1, |n| counts(n).0 == 2);
    assert_eq!(counts(&n), (2, 1), "held: one under way");
    assert_eq!(sent(&n.b.dp), s1, "no second INIT");
    // Past the attempt's 5 s, given up (the hub answers nothing), in the back-off.
    n.until("the attempt given up", 6, |n| n.now >= t0 + 5_100);
    let s2 = sent(&n.b.dp);
    give(&n, 0x10, head(0xA3));
    n.until("B's third ask", 1, |n| counts(n).0 == 3);
    assert_eq!(counts(&n), (3, 2), "held by the back-off");
    for _ in 0..50 {
        n.step(1);
    }
    assert_eq!(sent(&n.b.dp), s2, "no INIT in the back-off");
    eprintln!(
        "B's handshake messages: {s0:?} before, {s1:?} at the first head, {s2:?} after the attempt"
    );
    n.hub_quiet = false;
    n.end();
}

/// Control §3.4 through real nodes and data loops (interface v2.19): member A's operator
/// asks for a rotation. A's control thread makes the new keys and keeps them in its key
/// file beside the current ones, its node builds the binding on its head and has the
/// device key sign it; the test signer co-signs that body, and the hub and both members
/// apply it. A's key file then holds the new keys as its current ones and none pending,
/// and a handshake B starts with A, which B now addresses to A's new key, makes a normal
/// session.
fn rotate_a(n: &mut Net) {
    let (new_s, messages) = a_binding_cosigned(n);
    let keys = Arc::clone(n.a.keys.as_ref().expect("A's key file"));
    give_every_machine(n, &messages);
    n.until("A's new keys are its current ones", 30, |_| {
        let k = keys.lock().unwrap();
        k.key().static_public(&P) == new_s && k.key().next.is_none()
    });
    assert!(
        n.a.trace
            .lock()
            .unwrap()
            .iter()
            .any(|(_, _, e)| e.iter().any(|e| e.starts_with("own-binding epoch="))),
        "A's node said the binding is applied"
    );
}

/// [`rotate_a`]'s first half: A's operator asks for a rotation, A's node builds and signs
/// the binding and keeps it, and the test signer co-signs it. The new static key, and the
/// entry as the messages every machine is given.
fn a_binding_cosigned(n: &mut Net) -> ([u8; 32], Vec<k5control::file::Message>) {
    let port = n.a.handle.as_ref().expect("A's control thread").port();
    let answer = port
        .call(run::OwnedCommand::Rotate, Duration::from_secs(10))
        .expect("an answer");
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    let keys = Arc::clone(n.a.keys.as_ref().expect("A's key file"));
    let new_s = {
        let k = keys.lock().unwrap();
        let next = k
            .key()
            .next
            .as_ref()
            .expect("the new keys beside the current ones");
        next.static_public(&P)
    };
    let mut built = None;
    let binding = n.a.dir.join(FileId::Binding.name());
    n.until("A's binding built, signed and kept", 30, |_| {
        built = std::fs::read(&binding)
            .ok()
            .and_then(|b| files::read_binding(&P, &b).ok())
            .and_then(|k| k.built);
        built.is_some()
    });
    let mut entry = SignedEntry::decode(&built.unwrap()).expect("a signed entry");
    match entry.body.change(&P).expect("a change") {
        Change::Binding { peer_id, s, .. } => {
            assert_eq!((peer_id, s), (n.a.id, new_s), "A's binding of its new key");
        }
        other => panic!("not a binding: {other:?}"),
    }
    // The test signer co-signs it, and every machine is given it.
    let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("the test signer");
    entry.cosign = Some(
        signer
            .sign(b"k5r cosign", &entry.cosign_object(), Rnd::fresh(&mut Os))
            .expect("signed"),
    );
    let messages = vec![k5control::file::Message {
        ctype: 0x12,
        body: entry.encode(),
    }];
    (new_s, messages)
}

/// `messages` imported at every machine, as an operator's `k5net import`.
fn give_every_machine(n: &Net, messages: &[k5control::file::Message]) {
    for m in [&n.h, &n.a, &n.b] {
        let answer = m
            .handle
            .as_ref()
            .unwrap()
            .port()
            .call(
                run::OwnedCommand::Imported {
                    messages: messages.to_vec(),
                },
                Duration::from_secs(10),
            )
            .expect("an answer");
        assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    }
}

/// Review H3 through the real node: A's key file holds next keys that no binding names,
/// as a stop between `rotate`'s write of the key file and the node's of its binding
/// leaves it. A's control thread starts again: its node reads no binding file, and its
/// roster names A's current key, so at `Ready` the keys are erased from the key file,
/// and `k5net rotate` begins a rotation again.
#[test]
fn next_keys_a_stop_left_are_erased_when_the_real_node_is_ready() {
    let mut n = Net::with_keys();
    n.until("A's node ready", 30, |n| {
        n.a.handle.as_ref().is_some_and(|h| h.view().ready)
    });
    n.a.handle.take().unwrap().shutdown();
    let keys = Arc::clone(n.a.keys.as_ref().expect("A's key file"));
    keys.lock().unwrap().begin_rotation().unwrap();
    let left = {
        let k = keys.lock().unwrap();
        k.key().next.as_ref().unwrap().static_public(&P)
    };
    assert!(!n.a.dir.join(FileId::Binding.name()).exists(), "no binding");
    n.a.start(Role::Member);
    n.until("the keys no binding names erased", 30, |_| {
        keys.lock().unwrap().key().next.is_none()
    });
    let path = k5net_daemon::keyfile::path(&n.a.dir);
    assert!(
        k5net_daemon::keyfile::load(&path).unwrap().next.is_none(),
        "erased from the disk"
    );
    let answer =
        n.a.handle
            .as_ref()
            .unwrap()
            .port()
            .call(run::OwnedCommand::Rotate, Duration::from_secs(10))
            .expect("an answer");
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    let new = keys
        .lock()
        .unwrap()
        .key()
        .next
        .as_ref()
        .map(|k| k.static_public(&P));
    assert!(new.is_some_and(|s| s != left), "a new rotation's keys");
    n.stop();
}

/// Promote-binding through the real node: A's binding is co-signed and given to every
/// machine while A's key file cannot be written (a directory where its `key.new` goes).
/// A's node says the binding is applied (`OwnBinding`) and deletes its binding file in
/// the same step. The promotion fails and is alarmed; the binding file is kept, and the
/// keys are not promoted. The blocker goes, and with `restart` A's control thread starts
/// again. Then A's key file holds the new keys as its current ones and none pending, and
/// the binding file is gone.
fn a_promotion_the_key_file_refused(restart: bool) {
    let mut n = Net::with_keys();
    n.until("A's node ready", 30, |n| {
        n.a.handle.as_ref().is_some_and(|h| h.view().ready)
    });
    let (new_s, messages) = a_binding_cosigned(&mut n);
    let keys = Arc::clone(n.a.keys.as_ref().expect("A's key file"));
    let binding = n.a.dir.join(FileId::Binding.name());
    let blocker = n.a.dir.join(k5net_daemon::keyfile::NEW_FILE);
    std::fs::create_dir(&blocker).unwrap();
    give_every_machine(&n, &messages);
    n.until("A's alarm: the keys not made current", 30, |n| {
        n.a.handle.as_ref().is_some_and(|h| {
            h.view()
                .alarms
                .iter()
                .any(|a| a.contains("could not be made current in the key file"))
        })
    });
    // A second of the clock for the disk thread: a delete of the binding file the
    // control thread carried out would be done.
    let end = n.now + 1_000;
    n.until("a second", 2, |n| n.now >= end);
    assert!(
        binding.exists(),
        "A's binding file is kept while its keys are not promoted"
    );
    {
        let k = keys.lock().unwrap();
        assert_ne!(k.key().static_public(&P), new_s, "not promoted");
        assert_eq!(
            k.key().next.as_ref().map(|x| x.static_public(&P)),
            Some(new_s),
            "still pending"
        );
    }
    std::fs::remove_dir(&blocker).unwrap();
    if restart {
        n.a.handle.take().unwrap().shutdown();
        n.a.start(Role::Member);
    } else {
        // The 10 s until the promotion is tried again, 10 ms of the clock a step: at 1 ms
        // a step they take a minute of the wall on a loaded machine.
        let end = n.now + run::PROMOTE_AGAIN_MS;
        while n.now < end {
            n.step(10);
        }
    }
    n.until("A's new keys are its current ones", 30, |_| {
        let k = keys.lock().unwrap();
        k.key().static_public(&P) == new_s && k.key().next.is_none()
    });
    n.until("A's binding file deleted", 30, |_| !binding.exists());
    let path = k5net_daemon::keyfile::path(&n.a.dir);
    let read = k5net_daemon::keyfile::load(&path).unwrap();
    assert_eq!(read.static_public(&P), new_s, "on the disk");
    assert!(read.next.is_none(), "none pending on the disk");
    n.stop();
}

/// [`a_promotion_the_key_file_refused`], A's control thread started again: its real node
/// reads the binding file the first one kept, is told again that it is applied, and the
/// keys are promoted at the start.
#[test]
fn a_promotion_the_key_file_refused_is_done_by_the_real_nodes_next_start() {
    a_promotion_the_key_file_refused(true);
}

/// [`a_promotion_the_key_file_refused`] with no restart: A's control thread tries the
/// promotion again 10 s after it failed, and does it.
#[test]
fn a_promotion_the_key_file_refused_is_tried_again_by_the_real_nodes_daemon() {
    a_promotion_the_key_file_refused(false);
}

/// The rotation of a member with a pair key and a normal session with B already: after
/// it is applied, B and A come to a normal session that B made under A's new key.
#[test]
fn a_members_rotation_is_signed_applied_and_answered_under_its_new_key() {
    let mut n = Net::with_keys();
    n.until("a normal session between A and B", 60, |n| {
        Net::normal(&n.a.dp, &n.b.id) && Net::normal(&n.b.dp, &n.a.id)
    });
    rotate_a_and_wait_for_its_endpoint(&mut n);
    after_the_rotation(n);
}

/// First contact between A and B after A's rotation (no session before it): B and A
/// come to a normal session all the same. (Fails today: the authors' ruling on K5P's
/// epoch rule and §8.4's old-key sessions is awaited.)
#[test]
fn a_first_contact_after_a_members_rotation_comes_to_a_normal_session() {
    let mut n = Net::with_keys();
    n.until("A and B leased each other", 30, |n| {
        Net::admitted_at(&n.a, &n.b.id, true).is_some()
            && Net::admitted_at(&n.b, &n.a.id, true).is_some()
    });
    rotate_a_and_wait_for_its_endpoint(&mut n);
    after_the_rotation(n);
}

/// A's rotation with nothing started by hand: the normal session A and B held before
/// it is an old key's at both ends, and a normal session that A made under its new key
/// comes by the next rekey at the latest (K5P §8.4, at most `REKEY_AFTER_MS` after that
/// session began, then the second handshake of draft 98). A handshake a loop starts
/// itself for its traffic may bring it sooner.
#[test]
fn a_members_rotation_reaches_its_new_key_at_the_next_rekey() {
    let mut n = Net::with_keys();
    n.until("a normal session between A and B", 60, |n| {
        Net::normal(&n.a.dp, &n.b.id) && Net::normal(&n.b.dp, &n.a.id)
    });
    rotate_a_and_wait_for_its_endpoint(&mut n);
    let end = n.now + k5p::session::REKEY_AFTER_MS + 10_000;
    until_a_new_key_session(&mut n, end, Duration::from_secs(300), false);
    let a = n.a.id;
    assert_eq!(
        n.b.dp.endpoint().hand_given_starts(&a),
        Some(0),
        "nothing was started by hand"
    );
    n.stop();
}

/// A's rotation ([`rotate_a`], which waits for A's key file and node), and then until
/// A's endpoint has applied it: each session A held before it, with the hub or with B,
/// is an old key's at A (`session_old_key` yes) or gone. Before that instant a session
/// A holds reads "not old" whatever key made it.
fn rotate_a_and_wait_for_its_endpoint(n: &mut Net) {
    let peers = [n.h.id, n.b.id];
    let held: Vec<(PeerId, u32)> = {
        let ep = n.a.dp.endpoint();
        peers
            .iter()
            .flat_map(|p| Slot::ALL.iter().map(move |s| (*p, *s)))
            .filter_map(|(p, s)| ep.session(&p, s).map(|(i, _)| (p, i)))
            .collect()
    };
    assert!(!held.is_empty(), "A holds a session before its rotation");
    rotate_a(n);
    n.until(
        "A's endpoint applied the rotation: each session A held before it is an old key's or gone",
        30,
        |n| {
            let ep = n.a.dp.endpoint();
            held.iter().all(|(p, i)| {
                Slot::ALL
                    .iter()
                    .find(|s| ep.session(p, **s).is_some_and(|(j, _)| j == *i))
                    .is_none_or(|s| ep.session_old_key(p, *s) == Some(true))
            })
        },
    );
}

/// B and A after A's rotation: a session B starts with A's new key, and a normal one
/// that A made under its NEW static key (`session_old_key`: not a previous key's, at A).
fn after_the_rotation(mut n: Net) {
    // B starts a handshake with A by hand at each step (one at a time: a start while
    // one is under way is refused) until A holds a normal session under its new key.
    // A session B made before it took A's new record, even a millisecond before, is an
    // old key's at both ends once B takes it, and is moved to the new key only at the
    // next rekey (K5P §8.4): so neither a new index nor B's mark at one instant is
    // enough, as B may take the record after A's endpoint applied the entry. A's KEM key
    // changed, so the pair key is made again: the first such session may be restricted,
    // and a normal one follows.
    let end = n.now + 120_000;
    until_a_new_key_session(&mut n, end, Duration::from_secs(120), true);
    let a = n.a.id;
    assert!(
        n.b.dp.endpoint().hand_given_starts(&a).unwrap_or(0) >= 1,
        "B started a handshake by hand"
    );
    n.stop();
}

/// Steps 1 ms at a time until A holds a normal session with B that A made under its new
/// static key (`session_old_key` no at A): at most until `end` on the clock and `wall`
/// of the wall, else a failure that shows every session both ways. With `by_hand`, B
/// starts a handshake with A by hand at each step.
fn until_a_new_key_session(n: &mut Net, end: u64, wall: Duration, by_hand: bool) {
    let (a, b) = (n.a.id, n.b.id);
    let under_the_new_key = |n: &Net| {
        Slot::ALL.iter().any(|s| {
            matches!(n.a.dp.endpoint().session(&b, *s), Some((_, Kind::Normal)))
                && n.a.dp.endpoint().session_old_key(&b, *s) == Some(false)
        })
    };
    let t0 = Instant::now();
    while !under_the_new_key(n) {
        if n.now >= end || t0.elapsed() >= wall {
            let both = |l: &Loop, p: &PeerId| -> Vec<(Slot, u32, Kind, Option<bool>)> {
                Slot::ALL
                    .iter()
                    .filter_map(|s| {
                        let old = l.endpoint().session_old_key(p, *s);
                        l.endpoint().session(p, *s).map(|(i, k)| (*s, i, k, old))
                    })
                    .collect()
            };
            let stored = |l: &Loop, p: &PeerId| {
                l.endpoint()
                    .stored_keys(p)
                    .map(|k| (k.current.is_some(), k.previous.is_some()))
            };
            panic!(
                "timed out at {} ms: a normal session at A with B under A's new key \
                 (slot, index, kind, old_key)\n\
                 B's sessions with A {:?}\n\
                 A's sessions with B {:?}\n\
                 stored pair keys (current, previous): at B for A {:?}, at A for B {:?}\n\
                 A's k5-p counters {:?}\nB's k5-p counters {:?}",
                n.now,
                both(&n.b.dp, &n.a.id),
                both(&n.a.dp, &n.b.id),
                stored(&n.b.dp, &n.a.id),
                stored(&n.a.dp, &n.b.id),
                n.a.dp.observer().endpoint_counters(),
                n.b.dp.observer().endpoint_counters(),
            );
        }
        if by_hand {
            let now = n.now;
            let _ = n.b.dp.observer().connect_by_hand(&a, now);
        }
        n.step(1);
    }
}

/// Control §3.4, change `0x04`, through real nodes and data loops (interface v2.20):
/// member A's device key is replaced by the one beside it (`device-key-next`). The
/// entry, approved by both tokens and co-signed, is given to every machine. A's control
/// thread makes the key file the new `peer_id`'s, with no pair keys, makes the next
/// device key its device key, and ends the process with the restart status. Started
/// again as the new `peer_id` from what is on its disk, A comes to a normal session with
/// B, and B with it; B holds no session with the old `peer_id`.
#[test]
fn a_members_device_key_replacement_restarts_it_as_its_new_peer_id() {
    const NEXT: u8 = 0x7A;
    let mut n = Net::with_next_device_key(NEXT);
    let old = n.a.id;
    let new = n.a.next.expect("A's next device key");
    assert_ne!(old, new);
    n.until("a normal session between A and B", 60, |n| {
        Net::normal(&n.a.dp, &n.b.id) && Net::normal(&n.b.dp, &n.a.id)
    });
    let after = replace_a(&mut n, NEXT);
    until_a_exits(&mut n, 1);
    n.a.handle.take().unwrap().shutdown();
    a_starts_again_as(n, old, new, NEXT, &after);
}

/// The same, with the next device key made AFTER A's control thread started (`k5net key
/// --device --next` on a machine that is up), so not given at its `Start`. When the entry
/// is applied, A's own `peer_id` has left the roster for that key: A's control thread
/// ends the process with the restart status, nothing switched yet. The start that follows
/// gives the key; the node says the replacement there, and the switch and the second
/// restart follow as above.
#[test]
fn a_next_device_key_made_after_the_start_is_taken_up_by_a_restart() {
    const NEXT: u8 = 0x7B;
    let mut n = Net::made(true, entry0_joinable(), true, None);
    let old = n.a.id;
    n.until("a normal session between A and B", 60, |n| {
        Net::normal(&n.a.dp, &n.b.id) && Net::normal(&n.b.dp, &n.a.id)
    });
    let new = n.a.with_next_device_key(NEXT);
    assert!(n.a.next.is_none(), "not given at its start");
    let after = replace_a(&mut n, NEXT);
    until_a_exits(&mut n, 1);
    // Nothing switched: the key file names the old peer_id (it was never written over),
    // the next key is beside.
    assert_eq!(
        n.a.keys
            .as_ref()
            .expect("A's key file")
            .lock()
            .unwrap()
            .key()
            .peer_id,
        old,
        "the key file still names the old peer_id"
    );
    assert!(
        k5net_daemon::keyfile::load(&k5net_daemon::keyfile::path(&n.a.dir))
            .is_ok_and(|k| k.peer_id == old)
            || !k5net_daemon::keyfile::path(&n.a.dir).exists(),
        "nor does the disk name another"
    );
    assert!(
        n.a.dir.join("keys").join(run::NEXT_DEVICE_KEY).exists(),
        "the next key is still beside the device key"
    );
    // The start: the control thread again, given the next key as the daemon's start
    // reads it from the disk.
    n.a.handle.take().unwrap().shutdown();
    n.a.exits.lock().unwrap().clear();
    n.a.next = Some(new);
    n.a.start(Role::Member);
    until_a_exits(&mut n, 1);
    n.a.handle.take().unwrap().shutdown();
    a_starts_again_as(n, old, new, NEXT, &after);
}

/// The same replacement with the entry given to the hub ALONE: control §2.4 (draft
/// 140), "The machine an entry removes is sent it first", for a change `0x04`, through
/// real nodes and data loops. Nothing is given to A or to B by hand. The hub saves the
/// entry and, before it erases A's old `peer_id`, sends A the `ENTRY` and then its
/// `HEAD` on the session it still holds with it; A applies it, switches to its next
/// device key and ends the process with the restart status, as in the first test. B
/// has the entry as any accepted entry is passed on. Started again as the new
/// `peer_id`, A comes to a normal session with B, and B holds none with the old one.
/// (Before draft 140 the hub erased first: A, holding a key no machine admitted any
/// longer, never learned of its own replacement except by `k5net import`.)
#[test]
fn a_members_device_key_replacement_given_to_the_hub_alone_reaches_it_by_the_network() {
    const NEXT: u8 = 0x7C;
    let mut n = Net::with_next_device_key(NEXT);
    let old = n.a.id;
    let new = n.a.next.expect("A's next device key");
    assert_ne!(old, new);
    n.until(
        "normal sessions between A and B, and the hub's with each",
        60,
        |n| {
            Net::normal(&n.a.dp, &n.b.id)
                && Net::normal(&n.b.dp, &n.a.id)
                && Net::normal(&n.h.dp, &n.a.id)
                && Net::normal(&n.h.dp, &n.b.id)
        },
    );
    let after = replace_a_given(&mut n, NEXT, false);
    until_a_exits(&mut n, 1);
    n.a.handle.take().unwrap().shutdown();
    a_starts_again_as(n, old, new, NEXT, &after);
}

/// Control §2.4 (draft 140), "The machine an entry removes is sent it first", for the
/// network's ONLY hub and a change `0x04` of its own device key, through real nodes and
/// data loops. The hub's control thread runs with a key file, its device key and a next
/// one beside it; the entry is given to the hub ALONE, and nothing to A or to B. No
/// other machine can tell the members: each holds a session with the hub and none that
/// does not pass through it.
///
/// 1. The hub's effects, in the order its node gave them (the daemon carries them out
///    in that order): to A and to B the `ENTRY` and then a `HEAD`, before it says its
///    own replacement (`own-device-replaced`), at which its control thread makes the
///    key file its new `peer_id`'s and ends the process.
/// 2. A and B each forget the hub's old `peer_id` and then admit its new one, and their
///    loops hold no session with the old one.
/// 3. The hub's control thread ends the process with the restart status.
///
/// The hub is not started again here: its start as its new `peer_id`, and the sessions
/// that follow, are not this test's. (Before draft 140 the hub erased first: its members
/// held the old roster and called a hub that was no longer there, until the entry was
/// carried to each by hand.)
#[test]
fn a_sole_hubs_device_key_replacement_given_to_it_alone_is_sent_to_its_members_first() {
    const NEXT: u8 = 0x7D;
    let mut n = Net::made(true, entry0_joinable(), false, None);
    // The hub's control thread again, as the daemon runs it on a machine with a next
    // device key: its key file, its device key, and the next key given at its start.
    n.h.handle.take().unwrap().shutdown();
    n.h.with_keys(&HUB);
    n.h.next = Some(n.h.with_next_device_key(NEXT));
    n.h.start(Role::Hub);
    let old = n.h.id;
    let new = n.h.next.expect("the hub's next device key");
    assert_ne!(old, new);
    let (a, b) = (n.a.id, n.b.id);
    n.until(
        "normal sessions between A and B, and the hub's with each",
        60,
        |n| {
            Net::normal(&n.a.dp, &n.b.id)
                && Net::normal(&n.b.dp, &n.a.id)
                && Net::normal(&n.h.dp, &n.a.id)
                && Net::normal(&n.h.dp, &n.b.id)
        },
    );
    replacement_given(&mut n, old, NEXT, false);

    // 2. Each member forgets the hub's old peer_id and admits its new one.
    let hex = k5net_daemon::hex::encode;
    let forget = format!("forget peer={}", hex(&old));
    let admit = format!("admit peer={} ", hex(&new));
    // Where in its effects, in order, a machine first forgot the old peer_id and first
    // admitted the new one.
    let told = |m: &Machine| -> Option<(usize, usize)> {
        let trace = m.trace.lock().unwrap();
        let (mut forgot, mut admitted) = (None, None);
        for (at, e) in trace.iter().flat_map(|(_, _, e)| e.iter()).enumerate() {
            if forgot.is_none() && *e == forget {
                forgot = Some(at);
            }
            if admitted.is_none() && e.starts_with(&admit) {
                admitted = Some(at);
            }
        }
        Some((forgot?, admitted?))
    };
    let gone = |m: &Machine| {
        Slot::ALL
            .iter()
            .all(|s| m.dp.endpoint().session(&old, *s).is_none())
    };
    n.until(
        "A and B forget the hub's old peer_id, admit its new one, and hold no session \
         with the old one",
        30,
        |n| told(&n.a).is_some() && told(&n.b).is_some() && gone(&n.a) && gone(&n.b),
    );
    for (name, m) in [("A", &n.a), ("B", &n.b)] {
        let (forgot, admitted) = told(m).expect("checked above");
        assert!(
            forgot < admitted,
            "{name} forgets the old peer_id before it admits the new one"
        );
    }

    // 3. The hub's control thread ends the process, with the restart status.
    let exits = Arc::clone(&n.h.exits);
    n.until("the hub's control thread ends the process", 30, |_| {
        !exits.lock().unwrap().is_empty()
    });
    assert_eq!(
        *exits.lock().unwrap(),
        vec![k5net_daemon::run::RESTART_STATUS],
        "once, with the restart status"
    );

    // 1. What the hub's node gave, in order: to each member the ENTRY and then a HEAD,
    // before its own replacement is said.
    let hub: Vec<String> =
        n.h.trace
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(_, _, e)| e.clone())
            .collect();
    let own = format!("own-device-replaced peer_id={}", hex(&new));
    let own_at = hub
        .iter()
        .position(|e| *e == own)
        .expect("the hub's node says its own replacement");
    for (name, peer) in [("A", a), ("B", b)] {
        let entry = format!("send peer={} ctype=0x12 ", hex(&peer));
        let head = format!("send peer={} ctype=0x10 ", hex(&peer));
        let entry_at = hub
            .iter()
            .position(|e| e.starts_with(&entry))
            .unwrap_or_else(|| panic!("the hub sends {name} no ENTRY"));
        let head_at = hub
            .iter()
            .enumerate()
            .position(|(at, e)| at > entry_at && e.starts_with(&head))
            .unwrap_or_else(|| panic!("the hub sends {name} no HEAD after the ENTRY"));
        assert!(
            entry_at < head_at && head_at < own_at,
            "to {name}: the ENTRY (effect {entry_at}), then a HEAD (effect {head_at}), \
             before the hub says its own replacement (effect {own_at})"
        );
        // From that step the hub is its new peer_id and every session it held is erased
        // (control 3.4): its node forgets each member after the HEAD it sent it, and
        // before it says its own replacement.
        let forget = format!("forget peer={}", hex(&peer));
        let forget_at = hub
            .iter()
            .enumerate()
            .position(|(at, e)| at > head_at && *e == forget)
            .unwrap_or_else(|| panic!("the hub does not forget {name} after its HEAD"));
        assert!(
            forget_at < own_at,
            "{name} is forgotten (effect {forget_at}) before the hub says its own \
             replacement (effect {own_at})"
        );
    }
    // And it admits no one from then: not its own new peer_id at any time, and nobody
    // once its replacement is said. (Its process goes on in this harness, whose exit
    // only records the status.)
    assert!(
        !hub.iter().any(|e| e.starts_with(&admit)),
        "the hub's node never admits its own new peer_id"
    );
    assert!(
        !hub[own_at..].iter().any(|e| e.starts_with("admit peer=")),
        "the hub's node admits no one after its own replacement"
    );
    n.stop();
}

/// The replacement of A's device key by the key of `seed`, on entry 0 of
/// [`entry0_joinable`]'s world, approved by both tokens and co-signed, given to every
/// machine. The state after it.
fn replace_a(n: &mut Net, seed: u8) -> k5control::state::State {
    replace_a_given(n, seed, true)
}

/// [`replace_a`]'s entry, given to every machine (`every`) or to the hub alone.
fn replace_a_given(n: &mut Net, seed: u8, every: bool) -> k5control::state::State {
    let old = n.a.id;
    replacement_given(n, old, seed, every)
}

/// The replacement of the device key of the machine `old` (a member or a hub of
/// [`entry0_joinable`]'s world) by the key of `seed`, on entry 0, approved by both tokens
/// and co-signed, given to every machine (`every`) or to the hub alone. The state after
/// it.
fn replacement_given(n: &mut Net, old: PeerId, seed: u8, every: bool) -> k5control::state::State {
    // The entry: the replacement on entry 0, both tokens' approvals, the signer's.
    let (e0, network) = entry0_joinable();
    let Change::Birth(st) = e0.body.change(&P).expect("a change") else {
        panic!("entry 0 is a birth");
    };
    let next = HybridSecret::from_seed(&P, &[seed; 32]).expect("a key pair");
    let change = k5net_daemon::tools::rekey::replacement(&P, &st, &old, next.public())
        .expect("the machine's replacement");
    let after = k5control::apply::apply(&P, &st, &change).expect("it applies");
    let (change_type, bytes) = change.encode();
    assert_eq!(change_type, 0x04);
    let body = Body {
        network_id: network,
        epoch: 1,
        prev: e0.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let digest = body.approval_digest(&P);
    let approvals = st
        .admin
        .iter()
        .enumerate()
        .map(|(i, record)| {
            let k = [0x61u8, 0x62]
                .iter()
                .map(|seed| HybridSecret::from_seed(&P, &[*seed; 32]).expect("a key pair"))
                .find(|k| record[1..33] == k.public().ed)
                .expect("a token of the world");
            let sig = k.sign(b"", &digest, Rnd::fresh(&mut Os)).expect("signs");
            Approval::Indexed(i as u8, sig[..64].try_into().expect("64 bytes"))
        })
        .collect();
    let mut entry = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("the test signer");
    entry.cosign = Some(
        signer
            .sign(b"k5r cosign", &entry.cosign_object(), Rnd::fresh(&mut Os))
            .expect("signed"),
    );
    let messages = vec![k5control::file::Message {
        ctype: 0x12,
        body: entry.encode(),
    }];
    let machines = [&n.h, &n.a, &n.b];
    let given = if every { &machines[..] } else { &machines[..1] };
    for m in given {
        let answer = m
            .handle
            .as_ref()
            .unwrap()
            .port()
            .call(
                run::OwnedCommand::Imported {
                    messages: messages.clone(),
                },
                Duration::from_secs(10),
            )
            .expect("an answer");
        assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    }
    after
}

/// Until A's control thread has ended the process `times` times, each with the restart
/// status.
fn until_a_exits(n: &mut Net, times: usize) {
    let exits = Arc::clone(&n.a.exits);
    n.until("A's control thread ends the process", 30, |_| {
        exits.lock().unwrap().len() >= times
    });
    assert_eq!(
        *exits.lock().unwrap(),
        vec![k5net_daemon::run::RESTART_STATUS; times],
        "with the restart status"
    );
}

/// After A's switch (its control thread stopped): what A's disk holds, then A started
/// again from it as `new`, until a normal session with B; B holds none with `old`.
fn a_starts_again_as(
    mut n: Net,
    old: PeerId,
    new: PeerId,
    seed: u8,
    after: &k5control::state::State,
) {
    let b = n.b.id;
    // What A's disk holds: the key file is the new peer_id's, with no pair keys; the
    // next device key is the device key, and no next one is left.
    let key =
        k5net_daemon::keyfile::load(&k5net_daemon::keyfile::path(&n.a.dir)).expect("A's key file");
    assert_eq!(key.peer_id, new, "the key file names the new peer_id");
    assert!(key.pairs.is_empty(), "no pair keys: they are made again");
    let record = after
        .members
        .iter()
        .find(|m| m.peer_id == new)
        .expect("the new record");
    assert_eq!(
        k5net_daemon::hex::encode(&key.static_public(&P)),
        k5net_daemon::hex::encode(&record.s),
        "the key file's static key is the one the new record names"
    );
    let keys = n.a.dir.join("keys");
    let mut device = vec![run::KEY_FILE_VERSION];
    device.extend_from_slice(&[seed; 32]);
    assert_eq!(
        std::fs::read(keys.join(run::key_name(KeyKind::Device))).unwrap(),
        device,
        "the next device key is the device key"
    );
    assert!(
        !keys.join(run::NEXT_DEVICE_KEY).exists(),
        "no next device key is left"
    );
    // A starts again from its disk: a new loop with the key file's key, its control
    // thread under the new peer_id, the same state directory.
    let mut fresh = machine_of(key, seed, false, n.a.virt, n.network);
    fresh.dir = n.a.dir.clone();
    let again = k5net_daemon::keyfile::load(&k5net_daemon::keyfile::path(&fresh.dir))
        .expect("A's key file");
    fresh.keys = Some(Arc::new(Mutex::new(KeyFile::new(&fresh.dir, again))));
    drop(std::mem::replace(&mut n.a, fresh));
    let (ra, rb, rh) = (n.a.real, n.b.real, n.h.real);
    let (va, vb, vh) = (n.a.virt, n.b.virt, n.h.virt);
    let sa = n._sinks.0.local_addr().unwrap();
    let now = n.now;
    n.h.dp
        .set_address_map(vec![(rh, vh), (ra, va), (rb, vb)], now);
    n.a.dp
        .set_address_map(vec![(ra, va), (rh, vh), (sa, vb)], now);
    n.a.start(Role::Member);
    assert_eq!(n.a.id, new);
    let (t0, end) = (Instant::now(), n.now + 120_000);
    while !(Net::normal(&n.a.dp, &b) && Net::normal(&n.b.dp, &new)) {
        if n.now >= end || t0.elapsed() >= Duration::from_secs(120) {
            let kinds = |l: &Loop, p: &PeerId| -> Vec<(Slot, Option<(u32, Kind)>)> {
                Slot::ALL
                    .iter()
                    .map(|s| (*s, l.endpoint().session(p, *s)))
                    .filter(|x| x.1.is_some())
                    .collect()
            };
            panic!(
                "timed out at {} ms: a normal session between A under its new peer_id and B\n\
                 A's sessions with H {:?}, with B {:?}; B's with A {:?}, H's with A {:?}\n\
                 A's node {:?}\nB's node {:?}\nH's node {:?}\n\
                 A's k5-p counters {:?}\nB's k5-p counters {:?}\nH's k5-p counters {:?}\n\
                 H's admits and forgets, in order (old A {}, new A {}): {:?}\n\
                 A's effects since its start again: {:?}",
                n.now,
                kinds(&n.a.dp, &n.h.id),
                kinds(&n.a.dp, &b),
                kinds(&n.b.dp, &new),
                kinds(&n.h.dp, &new),
                n.a.handle.as_ref().map(|h| run::summary(&h.view())),
                n.b.handle.as_ref().map(|h| run::summary(&h.view())),
                n.h.handle.as_ref().map(|h| run::summary(&h.view())),
                n.a.dp.observer().endpoint_counters(),
                n.b.dp.observer().endpoint_counters(),
                n.h.dp.observer().endpoint_counters(),
                k5net_daemon::hex::encode(&old),
                k5net_daemon::hex::encode(&new),
                n.h.trace
                    .lock()
                    .unwrap()
                    .iter()
                    .flat_map(|(_, _, e)| e.clone())
                    .filter(|e| e.starts_with("admit") || e.starts_with("forget"))
                    .map(|e| {
                        if e.contains(&k5net_daemon::hex::encode(&new)) {
                            e
                        } else {
                            e.chars().take(45).collect::<String>()
                        }
                    })
                    .collect::<Vec<_>>(),
                n.a.trace
                    .lock()
                    .unwrap()
                    .iter()
                    .flat_map(|(_, _, e)| e.clone())
                    .filter(|e| !e.starts_with("status"))
                    .collect::<Vec<_>>(),
            );
        }
        n.step(1);
    }
    assert!(
        Slot::ALL
            .iter()
            .all(|s| n.b.dp.endpoint().session(&old, *s).is_none()),
        "B holds no session with A's old peer_id"
    );
    n.stop();
}
