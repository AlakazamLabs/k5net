//! k5-p as a live interop peer: the line protocol of `tools/k5p-ref/INTEROP.md` (the
//! version at k5p-ref 43482af4) on stdin and stdout, and K5P on one UDP socket on
//! loopback. The reference's driver starts two peers, relays every datagram between
//! them and compares everything they say with the reference's own run.
//!
//! **Test only.** It needs the `test-hooks` feature, which a release build refuses, so it
//! is built only as a debug example:
//! `cargo build -p k5-p --features test-hooks --example interop_peer`.
//!
//! The endpoint does the protocol; this file only translates. Every random value is
//! asked of the driver (`NEED`), the clock is the driver's (`TURN`) or a real one
//! (`clock=wall`), and addresses are the driver's logical ones (`MAP`). What the
//! endpoint's `Output` does not say (the rule that dropped a datagram, why a handshake
//! started, why a session was erased) comes from `k5p::test_hooks`; what can be read by
//! looking (the current session, phases, the small-path mark, the cookie, the pair-key
//! state) is read after each input and reported when it changes.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use k5p::endpoint::{
    Config, ControlOut, Endpoint, Entropy, Event, Identity, InitSecrets, IpOut, Member, Output,
    Refused, RespSecrets, To,
};
use k5p::exchange::{ExchangeRandom, KeyStore, StoredKey};
use k5p::gate::{LOAD_QUEUE, RealGate};
use k5p::handshake::{InitRandom, RespRandom};
use k5p::join;
use k5p::keys::Secret;
use k5p::pairkey::{is_refresher, pair_key_id};
use k5p::responder::{After, Before, Gate, InitFacts, ResponderRandom, Source};
use k5p::session::{Kind, Role, Slot};
use k5p::test_hooks::{self, Note};
use k5p::wire::{Class, Suites};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
/// §4.4, §4.6: `bk` and `rk` are replaced every 120 s.
const ROTATION_MS: u64 = 120_000;

// ---------------------------------------------------------------------------
// Lines
// ---------------------------------------------------------------------------

/// The driver's side: lines in (read on a thread of their own, so that the wall clock's
/// loop can look without waiting) and lines out, each flushed.
struct Io {
    lines: Receiver<String>,
    /// Lines that arrived while a `GIVE` was awaited (only in the wall mode).
    held: RefCell<VecDeque<String>>,
}

impl Io {
    fn start() -> Rc<Io> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Rc::new(Io {
            lines: rx,
            held: RefCell::new(VecDeque::new()),
        })
    }

    fn say(&self, line: &str) {
        let mut out = std::io::stdout().lock();
        // A driver that has gone away ends the peer.
        if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
            std::process::exit(0);
        }
    }

    /// The next command, waiting for it. `None` at the end of input.
    fn next(&self) -> Option<String> {
        if let Some(line) = self.held.borrow_mut().pop_front() {
            return Some(line);
        }
        self.lines.recv().ok()
    }

    /// The next command if one is there now.
    fn try_next(&self) -> Option<String> {
        if let Some(line) = self.held.borrow_mut().pop_front() {
            return Some(line);
        }
        match self.lines.try_recv() {
            Ok(line) => Some(line),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => std::process::exit(0),
        }
    }

    /// The `GIVE` line answering a `NEED`. Anything else is a protocol error (§3.4),
    /// except a command the wall mode's driver sent meanwhile, which waits its turn.
    fn give(&self, label: &str, len: usize) -> Vec<u8> {
        loop {
            let Ok(line) = self.lines.recv() else {
                std::process::exit(0);
            };
            if let Some(hex) = line.strip_prefix("GIVE ") {
                match unhex(hex.trim()) {
                    Some(bytes) if bytes.len() == len => return bytes,
                    _ => fail("give", &format!("NEED {label} {len} was answered {line}")),
                }
            }
            if line.starts_with("HAND ") || line == "SYNC" {
                self.held.borrow_mut().push_back(line);
                continue;
            }
            fail("give", &format!("NEED {label} {len} was answered {line}"));
        }
    }
}

/// `ERR` and the end of the peer: the driver stops the scenario on it (§3).
fn fail(word: &str, text: &str) -> ! {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "ERR {word} {text}");
    let _ = out.flush();
    std::process::exit(1);
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text == "-" {
        return Some(Vec::new());
    }
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn arr<const N: usize>(text: &str, what: &str) -> [u8; N] {
    unhex(text)
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| fail("syntax", &format!("{what} is not {N} bytes of hex")))
}

/// An index as its four wire bytes (§2 of INTEROP.md).
fn idx(index: u32) -> String {
    hex(&index.to_le_bytes())
}

/// The `key=value` fields of a line, and its bare words.
fn fields(words: &[&str]) -> HashMap<String, String> {
    words
        .iter()
        .filter_map(|w| w.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn field<'a>(f: &'a HashMap<String, String>, key: &str) -> &'a str {
    f.get(key)
        .map(String::as_str)
        .unwrap_or_else(|| fail("syntax", &format!("no {key}=")))
}

fn num<T: std::str::FromStr>(f: &HashMap<String, String>, key: &str) -> T {
    field(f, key)
        .parse()
        .unwrap_or_else(|_| fail("syntax", &format!("{key}= is not a number")))
}

fn addr(text: &str) -> SocketAddr {
    text.parse()
        .unwrap_or_else(|_| fail("syntax", &format!("{text} is not an address")))
}

fn source_of(a: SocketAddr) -> Source {
    let addr = match a.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    Source {
        addr,
        port: a.port(),
    }
}

fn addr_of(s: &Source) -> SocketAddr {
    let v6 = Ipv6Addr::from(s.addr);
    let ip = match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    };
    SocketAddr::new(ip, s.port)
}

// ---------------------------------------------------------------------------
// Randomness: every value asked of the driver (§3.4)
// ---------------------------------------------------------------------------

struct Pull {
    io: Rc<Io>,
    /// This machine is the pair's refresher (R): it draws an exchange's `xid`.
    refresher: bool,
    /// Each index drawn, and whether as an initiator (`i`) or a responder (`r`).
    roles: Rc<RefCell<HashMap<u32, char>>>,
    /// Set when `bk` and `rk` are drawn.
    rotated: Rc<Cell<bool>>,
    /// The label of the last index drawn: an index in use is asked again under it.
    index_label: &'static str,
}

impl Pull {
    fn need(&mut self, label: &str, len: usize) -> Vec<u8> {
        self.io.say(&format!("NEED {label} {len}"));
        self.io.give(label, len)
    }

    fn need32(&mut self, label: &str) -> Secret {
        let v = self.need(label, 32);
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&v);
        s
    }

    fn index_as(&mut self, label: &'static str, role: char) -> u32 {
        self.index_label = label;
        let v = self.need(label, 4);
        let index = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
        self.roles.borrow_mut().insert(index, role);
        index
    }
}

impl Entropy for Pull {
    /// The index first: one in use is asked again before anything else is drawn for
    /// the message (INTEROP.md §3.4, draft 65).
    fn init(&mut self) -> InitRandom {
        let sender_index = self.index_as("index_i", 'i');
        let InitSecrets { e_i, kem_seed } = self.init_secrets();
        InitRandom {
            sender_index,
            e_i,
            kem_seed,
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        ResponderRandom {
            resp: self.resp(),
            cookie_nonce: self.cookie_nonce(),
        }
    }

    fn resp(&mut self) -> RespRandom {
        let sender_index = self.index_as("index_r", 'r');
        let RespSecrets {
            e_r,
            kem_randomness,
        } = self.resp_secrets();
        RespRandom {
            sender_index,
            e_r,
            kem_randomness,
        }
    }

    /// K5P §10's order (draft 71), which the endpoint asks in: the index alone, asked
    /// again while it is in use, and the ephemeral values only after it.
    fn init_index(&mut self) -> (u32, Option<InitSecrets>) {
        (self.index_as("index_i", 'i'), None)
    }

    fn init_secrets(&mut self) -> InitSecrets {
        let e_i = self.need32("e_i");
        let seed = self.need("kem_eph", 64);
        let mut kem_seed = Zeroizing::new([0u8; 64]);
        kem_seed.copy_from_slice(&seed);
        InitSecrets { e_i, kem_seed }
    }

    fn resp_index(&mut self) -> (u32, Option<RespSecrets>) {
        (self.index_as("index_r", 'r'), None)
    }

    fn resp_secrets(&mut self) -> RespSecrets {
        RespSecrets {
            e_r: self.need32("e_r"),
            kem_randomness: self.need32("kem_m"),
        }
    }

    /// An index in use, asked again under the label of the message it is for (§3.4).
    fn index(&mut self) -> u32 {
        let label = self.index_label;
        self.index_as(label, if label == "index_r" { 'r' } else { 'i' })
    }

    fn cookie_nonce(&mut self) -> [u8; 24] {
        let v = self.need("cookie_nonce", 24);
        let mut n = [0u8; 24];
        n.copy_from_slice(&v);
        n
    }

    fn exchange(&mut self) -> ExchangeRandom {
        let (xid, kem_randomness) = if self.refresher {
            let v = self.need("xid", 8);
            let mut xid = [0u8; 8];
            xid.copy_from_slice(&v);
            (xid, self.need32("pair_m_R"))
        } else {
            ([0u8; 8], self.need32("pair_m_O"))
        };
        ExchangeRandom {
            xid,
            kem_randomness,
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        self.rotated.set(true);
        let bk = self.need32("bk");
        let rk = self.need32("rk");
        (bk, rk)
    }

    fn jitter(&mut self) -> u8 {
        self.need("jitter", 1)[0]
    }
}

// ---------------------------------------------------------------------------
// The gate: k5-p's own, with "under load" forced by hand and watched
// ---------------------------------------------------------------------------

struct HookGate {
    inner: RealGate,
    force: Rc<Cell<bool>>,
    /// What the last INIT showed of "under load": `Some(true)` when it was answered with
    /// a cookie reply for load, `Some(false)` when a new INIT without a valid `mac2`
    /// was let through. Read and cleared after each input. The gate is never asked
    /// about load otherwise: asking would move its hold.
    seen: Rc<Cell<Option<bool>>>,
}

impl Gate for HookGate {
    fn before(&mut self, facts: &InitFacts, now_ms: u64) -> Before {
        self.inner
            .set_queue_len(if self.force.get() { LOAD_QUEUE + 1 } else { 0 });
        let b = self.inner.before(facts, now_ms);
        match b {
            Before::CookieReply => self.seen.set(Some(true)),
            Before::Open { repeat: false } if !facts.mac2_ok => self.seen.set(Some(false)),
            _ => {}
        }
        b
    }

    fn after(
        &mut self,
        facts: &InitFacts,
        principal: &[u8; 16],
        repeat: bool,
        now_ms: u64,
    ) -> After {
        self.inner.after(facts, principal, repeat, now_ms)
    }

    fn expire(&mut self, now_ms: u64) {
        self.inner.expire(now_ms);
    }

    /// The gate's forgetting is housekeeping, not one of §10's timers (INTEROP.md §5):
    /// it is done in the first turn after its time.
    fn next_deadline(&self) -> Option<u64> {
        None
    }
}

// ---------------------------------------------------------------------------
// The world (§3.2)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Ident {
    s: [u8; 32],
    kem_seed: [u8; 64],
    peer_id: [u8; 16],
}

#[derive(Clone, Default)]
struct World {
    network_id: [u8; 32],
    epoch: u64,
    head: [u8; 8],
    idents: HashMap<String, Ident>,
    members: HashSet<String>,
    hubs: HashSet<String>,
    admits: HashMap<String, String>,
    /// (peer, slot, key, role)
    pairkeys: Vec<(String, String, [u8; 32], String)>,
    invite: Option<String>,
    maps: Vec<(SocketAddr, SocketAddr)>,
}

impl World {
    fn take(&mut self, words: &[&str]) {
        let f = fields(words);
        match words[0] {
            "NETWORK" => {
                self.network_id = arr(field(&f, "id"), "id");
                self.epoch = num(&f, "epoch");
                self.head = arr(field(&f, "head"), "head");
            }
            "IDENTITY" => {
                let name = words.get(1).unwrap_or_else(|| fail("syntax", "no name"));
                let ed = unhex(field(&f, "ed")).unwrap_or_default();
                let mldsa = unhex(field(&f, "mldsa")).unwrap_or_default();
                if ed.len() != 32 || mldsa.len() != 1952 {
                    fail("syntax", "device keys are not 32 and 1952 bytes");
                }
                let mut peer_id = [0u8; 16];
                peer_id.copy_from_slice(&P.hash(&[b"k5p id", &ed, &mldsa])[..16]);
                self.idents.insert(
                    name.to_string(),
                    Ident {
                        s: arr(field(&f, "s"), "s"),
                        kem_seed: arr(field(&f, "kem_seed"), "kem_seed"),
                        peer_id,
                    },
                );
            }
            "MEMBER" => {
                self.members.insert(words[1].to_string());
            }
            "HUB" => {
                self.hubs.insert(words[1].to_string());
            }
            "ADMIT" => {
                self.admits
                    .insert(words[1].to_string(), words[2].to_string());
            }
            "PAIRKEY" => {
                let slot = field(&f, "slot").to_string();
                if slot != "current" && slot != "previous" {
                    fail(
                        "unsupported",
                        "PAIRKEY holds current and previous keys only",
                    );
                }
                self.pairkeys.push((
                    field(&f, "peer").to_string(),
                    slot,
                    arr(field(&f, "key"), "key"),
                    field(&f, "role").to_string(),
                ));
            }
            "INVITE" => self.invite = Some(field(&f, "code").to_string()),
            "MAP" => self
                .maps
                .push((addr(field(&f, "logical")), addr(field(&f, "real")))),
            _ => unreachable!(),
        }
    }

    fn ident(&self, name: &str) -> &Ident {
        self.idents
            .get(name)
            .unwrap_or_else(|| fail("syntax", &format!("no IDENTITY {name}")))
    }
}

/// A list of suites as `START` writes it: `1`, `2` or `1,2`.
fn suites_list(key: &str, text: &str) -> Suites {
    let mut byte = 0u8;
    for word in text.split(',') {
        let bit = match word {
            "1" => 1,
            "2" => 2,
            "" => fail("syntax", &format!("{key}= has an empty suite")),
            _ => fail(
                "unsupported",
                &format!("{key}= names a suite that is not 1 or 2"),
            ),
        };
        if byte & bit != 0 {
            fail("syntax", &format!("{key}= names a suite twice"));
        }
        byte |= bit;
    }
    Suites::from_byte(byte).unwrap_or_else(|_| fail("syntax", &format!("{key}= is empty")))
}

/// What `START` says.
#[derive(Clone)]
struct Start {
    me: String,
    peer: String,
    /// `suites=`: the list of this machine's own roster record.
    suites: Suites,
    /// `peer_suites=`: the list of the record it holds for its peer; `None` for `-`, a
    /// joiner that holds no record of its hub.
    peer_suites: Option<Suites>,
    lanes: u8,
    hub: bool,
    load_rate: u32,
    wall: bool,
    logical: SocketAddr,
    join: Option<String>,
}

impl Start {
    /// The list of the record this machine holds for `name`: its peer's as `START` gave
    /// it, and both suites for any other, of which `START` says nothing.
    fn suites_of(&self, name: &str) -> Suites {
        if name == self.peer {
            self.peer_suites.unwrap_or(Suites::BOTH)
        } else {
            Suites::BOTH
        }
    }
}

// ---------------------------------------------------------------------------
// The machine
// ---------------------------------------------------------------------------

/// A hand action (§3.5), queued for the next turn in the stepped mode.
#[derive(Clone)]
enum Hand {
    Handshake,
    Send {
        lane: u8,
        class: u8,
        data: Vec<u8>,
    },
    Control {
        ctype: u8,
        body: Vec<u8>,
    },
    Phase {
        lane: u8,
    },
    Refresh,
    Load(bool),
    Small {
        on: bool,
    },
    Admit(String, String),
    /// This machine's lease for that peer runs out (`true`) or returns.
    Lease {
        name: String,
        out: bool,
    },
    /// At a hub: a suspension of that member comes into force here, or ends here.
    SuspendPeer {
        name: String,
        on: bool,
    },
    /// At a member: it learns that a suspension against it is in force, or has ended.
    SuspendMe(bool),
    Restart {
        keep: bool,
    },
}

/// What was last reported of one session's lanes.
type Phases = Vec<(Option<u16>, Option<u8>)>;

/// What was last reported of the pair-key machine: its state, the current key's id and
/// the pending key's.
type PairKey = (&'static str, Option<[u8; 8]>, Option<[u8; 8]>);

struct Machine {
    io: Rc<Io>,
    world: World,
    start: Start,
    ep: Endpoint<HookGate>,
    pull: Pull,
    sock: UdpSocket,
    peer_logical: Option<SocketAddr>,
    /// The principal hand actions act on: the peer, or the invite at a hub, or the
    /// hub's join principal at a joiner.
    primary: [u8; 16],
    /// Every principal whose state is reported.
    principals: Vec<[u8; 16]>,
    force_load: Rc<Cell<bool>>,
    seen_load: Rc<Cell<Option<bool>>>,
    load_on: bool,
    roles: Rc<RefCell<HashMap<u32, char>>>,
    rotated: Rc<Cell<bool>>,
    /// The start of the rotation schedule: the `START` (0) or the last `HAND RESTART`.
    last_rotation: u64,
    /// A `HAND RESTART` was done and its rotation not yet seen.
    restarted: Cell<bool>,
    queued: Vec<Hand>,
    alarms: u64,
    /// The instant of the last turn.
    last_turn: Cell<u64>,
    /// `Counters::randomness_broken` as last reported (draft 66's alarm).
    randomness_broken: u64,
    // What was last reported.
    current: HashMap<[u8; 16], Option<u32>>,
    phases: HashMap<u32, Phases>,
    small: bool,
    cookie: Option<([u8; 16], u64)>,
    pk: Option<PairKey>,
}

/// The endpoint, as the world and `START` make it, with the stored keys given.
fn build(
    world: &World,
    start: &Start,
    pull: &mut Pull,
    force: Rc<Cell<bool>>,
    seen: Rc<Cell<Option<bool>>>,
    kept: Option<KeyStore>,
    now_ms: u64,
) -> (Endpoint<HookGate>, [u8; 16], Vec<[u8; 16]>) {
    let me = world.ident(&start.me).clone();
    let peer = world.ident(&start.peer).clone();
    let identity = Identity {
        peer_id: me.peer_id,
        network_id: world.network_id,
        static_secret: Zeroizing::new(me.s),
        kem: P.kem_keygen(&me.kem_seed),
        hub: start.hub,
    };
    // §4.1: the suite of this peer's INITs follows from its own list and its peer's, and
    // no setting names it.
    let config = Config {
        suites: start.suites,
        lanes: start.lanes,
        ..Config::default()
    };
    let gate = HookGate {
        inner: RealGate::with_load_rate(start.load_rate),
        force,
        seen,
    };
    pull.refresher = is_refresher(&me.peer_id, &peer.peer_id);
    let mut ep = Endpoint::new(&P, identity, config, gate, pull, now_ms);
    ep.set_roster(world.epoch, world.head);
    let mut principals = Vec::new();
    let mut primary = None;
    if let Some(code) = &start.join {
        let code = join::normalize_code(code).unwrap_or_else(|| fail("syntax", "join code"));
        let id = join::invite_id(&P, &world.network_id, &code);
        let psk = join::join_psk(&P, &world.network_id, &code, &id)
            .unwrap_or_else(|_| fail("crypto", "join_psk"));
        let principal = ep.join_through(P.dh_public(&peer.s), id, psk);
        // A joiner given its hub's list holds its hub's record (§4.9: one that holds
        // none, `peer_suites=-`, starts in suite 2).
        if let Some(hub) = start.peer_suites {
            ep.join_hub_suites(&principal, hub);
        }
        primary = Some(principal);
        principals.push(principal);
    }
    if world.members.contains(&start.peer) || world.hubs.contains(&start.peer) {
        let mut member = Member::new(
            peer.peer_id,
            P.dh_public(&peer.s),
            Box::new(P.kem_keygen(&peer.kem_seed).ek),
        )
        .hub(world.hubs.contains(&start.peer))
        .suites(start.peer_suites.unwrap_or(Suites::BOTH));
        apply_admit(
            &mut member,
            world.admits.get(&start.peer).map_or("yes", String::as_str),
            start.hub,
        );
        let store = kept.unwrap_or_else(|| {
            let mut current = None;
            let mut previous = None;
            for (name, slot, key, role) in &world.pairkeys {
                if name != &start.peer {
                    continue;
                }
                if (role == "R") != pull.refresher {
                    fail("unsupported", "PAIRKEY role= is not this machine's (§8.2)");
                }
                let stored = StoredKey {
                    key: Zeroizing::new(*key),
                    id: pair_key_id(&P, key),
                    made_ms: Some(0),
                };
                if slot == "current" {
                    current = Some(stored);
                } else {
                    previous = Some(stored);
                }
            }
            KeyStore::new(current, previous)
        });
        ep.set_member(member, store);
        primary.get_or_insert(peer.peer_id);
        principals.push(peer.peer_id);
    }
    if let Some(code) = &world.invite {
        let code = join::normalize_code(code).unwrap_or_else(|| fail("syntax", "invite code"));
        let id = join::invite_id(&P, &world.network_id, &code);
        let psk = join::join_psk(&P, &world.network_id, &code, &id)
            .unwrap_or_else(|_| fail("crypto", "join_psk"));
        let principal = ep.add_invite(id, psk);
        primary.get_or_insert(principal);
        principals.push(principal);
    }
    let primary = primary.unwrap_or_else(|| fail("syntax", "the peer is no member and no invite"));
    (ep, primary, principals)
}

/// §2's `admit` as the roster flags say it: control-only is a lease that is out; no is
/// a suspension, which a hub answers with its one door instead.
fn apply_admit(member: &mut Member, admit: &str, i_am_hub: bool) {
    match admit {
        "yes" => {
            member.suspended = false;
            member.lease_out = false;
        }
        "control-only" => {
            member.suspended = false;
            member.lease_out = true;
        }
        "no" if !i_am_hub => {
            member.suspended = true;
            member.lease_out = false;
        }
        "no" => fail(
            "unsupported",
            "admit no at a hub (k5-p answers a suspended member's door)",
        ),
        other => fail("syntax", &format!("admit {other}")),
    }
}

fn kind_word(kind: Kind) -> &'static str {
    match kind {
        Kind::Normal => "normal",
        Kind::Restricted => "restricted",
        Kind::ControlOnly => "control-only",
        Kind::Join => "join",
    }
}

/// The rule a datagram of this kind is dropped by if nothing more precise is said: its
/// type's first check (INTEROP.md §8).
fn first_step(bytes: &[u8]) -> &'static str {
    if bytes.len() < 16 {
        return "4/len";
    }
    match bytes[0] {
        0x01 => "4.1/1",
        0x02 => "4.3/1",
        0x03 => "4.6/initiator",
        0x04 => "4.5/1",
        0x05 if bytes[2] == 0x02 => "4.8/initiator",
        0x05 => "4.8/1",
        0x06 => "6/len",
        0x07 => "4.7",
        _ => "4/type",
    }
}

/// An IP packet without its padding: the inner header gives its length.
fn unpadded(packet: &[u8]) -> &[u8] {
    let len = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 4 => usize::from(u16::from_be_bytes([packet[2], packet[3]])),
        Some(6) if packet.len() >= 6 => {
            40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]))
        }
        _ => packet.len(),
    };
    &packet[..len.min(packet.len())]
}

impl Machine {
    fn new(io: Rc<Io>, world: World, start: Start) -> Machine {
        let sock = UdpSocket::bind("127.0.0.1:0")
            .unwrap_or_else(|e| fail("bind", &format!("UDP on 127.0.0.1: {e}")));
        let roles = Rc::new(RefCell::new(HashMap::new()));
        let rotated = Rc::new(Cell::new(false));
        let mut pull = Pull {
            io: Rc::clone(&io),
            refresher: false,
            roles: Rc::clone(&roles),
            rotated: Rc::clone(&rotated),
            index_label: "index_i",
        };
        let force_load = Rc::new(Cell::new(false));
        let seen_load = Rc::new(Cell::new(None));
        let (ep, primary, principals) = build(
            &world,
            &start,
            &mut pull,
            Rc::clone(&force_load),
            Rc::clone(&seen_load),
            None,
            0,
        );
        rotated.set(false);
        let peer_logical = world
            .maps
            .iter()
            .map(|(logical, _)| *logical)
            .find(|logical| *logical != start.logical);
        Machine {
            io,
            world,
            start,
            ep,
            pull,
            sock,
            peer_logical,
            primary,
            principals,
            force_load,
            seen_load,
            load_on: false,
            roles,
            rotated,
            last_rotation: 0,
            restarted: Cell::new(false),
            queued: Vec::new(),
            alarms: 0,
            last_turn: Cell::new(0),
            randomness_broken: 0,
            current: HashMap::new(),
            phases: HashMap::new(),
            small: false,
            cookie: None,
            pk: None,
        }
    }

    fn real_of(&self, logical: SocketAddr) -> Option<SocketAddr> {
        self.world
            .maps
            .iter()
            .find(|(l, _)| *l == logical)
            .map(|(_, r)| *r)
    }

    fn logical_of(&self, real: SocketAddr) -> Option<SocketAddr> {
        self.world
            .maps
            .iter()
            .find(|(_, r)| *r == real)
            .map(|(l, _)| *l)
    }

    /// Writes what one input caused: its datagrams (and sends them), then its events.
    fn emit(&mut self, t: u64, out: Output) {
        for d in &out.send {
            let to = match d.to {
                To::Source(s) => addr_of(&s),
                To::Peer(_) => self
                    .peer_logical
                    .unwrap_or_else(|| fail("unmapped", "no MAP for the peer")),
            };
            self.io
                .say(&format!("SENT t={t} to={to} bytes={}", hex(&d.bytes)));
            let real = self
                .real_of(to)
                .unwrap_or_else(|| fail("unmapped", &format!("no MAP for {to}")));
            if let Err(e) = self.sock.send_to(&d.bytes, real) {
                fail("send", &format!("to {real}: {e}"));
            }
        }
        let mut events: Vec<String> = Vec::new();
        let mut erased: Vec<(u32, String)> = Vec::new();
        for note in test_hooks::take_notes() {
            match note {
                Note::HsStart { index, why } => {
                    events.push(format!("hs-start index={} why={why}", idx(index)));
                }
                Note::HsResend { index, what } => {
                    events.push(format!("hs-resend index={} what={what}", idx(index)));
                }
                Note::HsEnd { index, why } => {
                    events.push(format!("hs-end index={} why={why}", idx(index)));
                }
                Note::ErasedSilently { index, why } => erased.push((index, why.to_string())),
            }
        }
        for e in &out.events {
            match *e {
                Event::Established {
                    peer,
                    session,
                    kind,
                    lanes,
                    ..
                } => {
                    let found = self.ep.peer_view(&peer, t).and_then(|v| {
                        let s = v.sessions.get(v.sessions.slot_of(session)?)?;
                        Some((s.remote_index(), s.role()))
                    });
                    let (remote, role) = match found {
                        Some((r, role)) => {
                            (idx(r), if role == Role::Initiator { 'i' } else { 'r' })
                        }
                        None => (
                            "-".into(),
                            *self.roles.borrow().get(&session).unwrap_or(&'?'),
                        ),
                    };
                    events.push(format!(
                        "est local={} remote={remote} kind={} lanes={lanes} role={role}",
                        idx(session),
                        kind_word(kind)
                    ));
                }
                Event::Erased { session, .. } => {
                    erased.push((session, test_hooks::erase_why(session).to_string()));
                }
                Event::Alarm { .. } => {
                    self.alarms += 1;
                    events.push("alarm what=wrong-tag".into());
                }
                Event::KeysChanged { .. } => {}
                // §3.7: written before the `current` line of the same instant.
                Event::Promoted { peer, session, .. } => {
                    let current = self
                        .ep
                        .peer_view(&peer, t)
                        .is_some_and(|v| v.sessions.slot_of(session) == Some(Slot::Current));
                    events.push(format!(
                        "promote local={} to={}",
                        idx(session),
                        if current { "current" } else { "previous" }
                    ));
                }
            }
        }
        // §10: sessions taken in ascending order of their index as four wire bytes.
        erased.sort_by_key(|(index, _)| index.to_le_bytes());
        // §3.7: a door's erasure is written before the `hs-start why=door` it leads to.
        let mut doors: Vec<String> = Vec::new();
        erased.retain(|(index, why)| {
            if why != "door" {
                return true;
            }
            self.phases.remove(index);
            doors.push(format!("erase local={} why=door", idx(*index)));
            false
        });
        doors.append(&mut events);
        let mut events = doors;
        self.watch_current(t, &mut events);
        for (index, why) in erased {
            self.phases.remove(&index);
            events.push(format!("erase local={} why={why}", idx(index)));
        }
        self.watch_phases(t, &mut events);
        for d in &out.ip {
            events.push(format!(
                "deliver local={} lane={} class={} what=ip data={}",
                idx(d.session),
                d.lane,
                d.class as u8,
                hex(unpadded(&d.packet))
            ));
        }
        for d in &out.probes {
            events.push(format!(
                "deliver local={} lane={} class={} what=probe data={}",
                idx(d.session),
                d.lane,
                d.class as u8,
                hex(&d.packet)
            ));
        }
        for h in out.heard.iter().filter(|h| h.empty) {
            events.push(format!(
                "deliver local={} lane={} class=0 what=empty data=-",
                idx(h.session),
                h.lane
            ));
        }
        for c in &out.control {
            let mut data = vec![c.ctype];
            data.extend_from_slice(&c.body);
            events.push(format!(
                "deliver local={} lane=0 class=0 what=control data={}",
                idx(c.session),
                hex(&data)
            ));
        }
        self.watch(t, &mut events);
        for e in events {
            self.io.say(&format!("EVENT t={t} {e}"));
        }
    }

    /// The current session, if it changed (§5): written right after the sessions made.
    fn watch_current(&mut self, t: u64, events: &mut Vec<String>) {
        for principal in self.principals.clone() {
            let Some(view) = self.ep.peer_view(&principal, t) else {
                continue;
            };
            let current = view.sessions.get(Slot::Current).map(|s| s.local_index());
            let before = self.current.insert(principal, current).flatten();
            if let Some(c) = current
                && Some(c) != before
            {
                events.push(format!("current local={}", idx(c)));
            }
        }
    }

    /// Each lane's phase, if it moved (§7): written before what the packet delivered.
    fn watch_phases(&mut self, t: u64, events: &mut Vec<String>) {
        for principal in self.principals.clone() {
            let Some(view) = self.ep.peer_view(&principal, t) else {
                continue;
            };
            for s in view.sessions.all() {
                let index = s.local_index();
                let now = s.phases();
                if let Some(old) = self.phases.get(&index) {
                    for (lane, (was, is)) in old.iter().zip(&now).enumerate() {
                        if let (Some(a), Some(b)) = (was.0, is.0)
                            && a != b
                        {
                            events.push(format!(
                                "phase local={} lane={lane} dir=send phase={b}",
                                idx(index)
                            ));
                        }
                        if let (Some(a), Some(b)) = (was.1, is.1)
                            && a != b
                        {
                            events.push(format!(
                                "phase local={} lane={lane} dir=recv phase={b}",
                                idx(index)
                            ));
                        }
                    }
                }
                self.phases.insert(index, now);
            }
        }
    }

    /// What else changed since the last input, by looking.
    fn watch(&mut self, t: u64, events: &mut Vec<String>) {
        // A rotation drawn at a restart starts the schedule again from that instant.
        if self.rotated.replace(false) && self.restarted.replace(false) {
            self.last_rotation = t;
        }
        // §4 (draft 66): 33 index draws all in use, counted; each is an alarm.
        let broken = self.ep.counters().randomness_broken;
        for _ in self.randomness_broken..broken {
            self.alarms += 1;
            events.push("alarm what=randomness".into());
        }
        self.randomness_broken = broken;
        if let Some(load) = self.seen_load.take()
            && load != self.load_on
        {
            self.load_on = load;
            events.push(format!("load {}", if load { "on" } else { "off" }));
        }
        for principal in self.principals.clone() {
            let Some(view) = self.ep.peer_view(&principal, t) else {
                continue;
            };
            if principal != self.primary {
                continue;
            }
            let small = view.small_path;
            let pair_state = view.pair_state;
            drop(view);
            if small != self.small {
                self.small = small;
                let at = self.peer_logical.map_or("-".into(), |a| a.to_string());
                events.push(format!(
                    "small addr={at} {}",
                    if small { "on" } else { "off" }
                ));
            }
            let cookie = self.ep.held_cookie(&principal);
            if cookie.is_some() && cookie != self.cookie {
                let at = self.peer_logical.map_or("-".into(), |a| a.to_string());
                events.push(format!("cookie stored addr={at}"));
            }
            self.cookie = cookie;
            if let Some(state) = pair_state {
                let keys = self.ep.pair_keys(&principal);
                let current = keys.and_then(|k| k.current);
                let pending = keys.and_then(|k| k.pending);
                let now = (state, current, pending);
                let before = self.pk.replace(now);
                match before {
                    Some((was, was_current, _)) if was != state => {
                        let key = match state {
                            "AwaitPK3" => pending,
                            "Done" => current,
                            _ if current != was_current => current,
                            _ => None,
                        };
                        events.push(match key {
                            Some(k) => format!("pk state={state} key={}", hex(&k)),
                            None => format!("pk state={state}"),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    /// One datagram from the socket, delivered at `t`.
    fn datagram(&mut self, t: u64, bytes: &[u8], from: SocketAddr) {
        test_hooks::reset();
        test_hooks::step(first_step(bytes));
        let out = self
            .ep
            .datagram_in(&P, bytes, source_of(from), t, &mut self.pull);
        let verdict = if test_hooks::was_dropped() {
            format!("dropped step={}", test_hooks::current_step())
        } else if let Some(code) = test_hooks::was_refused() {
            format!("refused step={code}")
        } else {
            "delivered".into()
        };
        self.io.say(&format!(
            "RECV t={t} from={from} bytes={} verdict={verdict}",
            hex(bytes)
        ));
        self.emit(t, out);
    }

    /// The principal a frame or a packet goes to: the first with a session (at a hub that
    /// also has the joiner as a member, the joiner's sessions are the invite's).
    fn with_session(&self, t: u64) -> [u8; 16] {
        self.principals
            .iter()
            .copied()
            .find(|p| {
                self.ep
                    .peer_view(p, t)
                    .is_some_and(|v| !v.sessions.all().is_empty())
            })
            .unwrap_or(self.primary)
    }

    /// The rule (INTEROP.md §8) by which the session that would carry a frame refuses
    /// it: a join session's (§4.9), an unknown `ctype` (§8.1), or a limited session's.
    fn refusal(&self, peer: &[u8; 16], ctype: u8, t: u64) -> &'static str {
        let join = self
            .ep
            .peer_view(peer, t)
            .is_some_and(|v| v.sessions.all().iter().any(|s| s.kind() == Kind::Join));
        if !k5p::ctypes::is_defined(ctype) {
            "8.1/ctype"
        } else if join {
            "4.9/ctype"
        } else {
            "6/limited"
        }
    }

    /// One hand action, done now.
    /// The roster's record of `name` as this machine holds it, before any change.
    fn member_of(&self, name: &str) -> Member {
        let ident = self.world.ident(name).clone();
        Member::new(
            ident.peer_id,
            P.dh_public(&ident.s),
            Box::new(P.kem_keygen(&ident.kem_seed).ek),
        )
        .hub(self.world.hubs.contains(name))
        .suites(self.start.suites_of(name))
    }

    fn hand(&mut self, t: u64, hand: Hand) {
        test_hooks::reset();
        let peer = match hand {
            Hand::Send { .. } | Hand::Control { .. } | Hand::Phase { .. } => self.with_session(t),
            _ => self.primary,
        };
        let mut out = Output::default();
        match hand {
            Hand::Handshake => {
                let _ = self
                    .ep
                    .connect_by_hand(&P, &peer, t, &mut self.pull, &mut out);
            }
            Hand::Send { lane, class, data } => {
                let mut packet = data;
                packet.resize(packet.len().div_ceil(16) * 16, 0);
                let class = if class == 2 {
                    Class::LatencyCritical
                } else {
                    Class::Ip
                };
                let ip = IpOut {
                    class,
                    lane,
                    packet: &packet,
                };
                if let Err(e) = self.ep.send_ip(&P, &peer, &ip, t, &mut self.pull, &mut out) {
                    self.io.say(&format!(
                        "EVENT t={t} not-sent what=ip lane={lane} why={e:?}"
                    ));
                }
            }
            Hand::Control { ctype, body } => {
                let message = ControlOut { ctype, body: &body };
                match self
                    .ep
                    .send_control(&P, &peer, &message, t, &mut self.pull, &mut out)
                {
                    Ok(()) => {}
                    // §4.9: at the sender, a frame its session does not carry is not sent,
                    // and that is said; INTEROP.md §8 names the rule.
                    Err(Refused::NotAllowed) => self.io.say(&format!(
                        "EVENT t={t} not-sent ctype={ctype:02x} step={}",
                        self.refusal(&peer, ctype, t)
                    )),
                    Err(e) => self
                        .io
                        .say(&format!("EVENT t={t} not-sent ctype={ctype:02x} why={e:?}")),
                }
            }
            Hand::Phase { lane } => {
                let spent = self.ep.peer_view(&peer, t).is_some_and(|v| {
                    v.sessions
                        .get(Slot::Current)
                        .is_some_and(|s| s.spend_phase(lane))
                });
                if !spent {
                    fail("phase", &format!("no current session with lane {lane}"));
                }
            }
            Hand::Refresh => self
                .ep
                .refresh_pair_key(&P, &peer, t, &mut self.pull, &mut out),
            Hand::Load(on) => {
                self.force_load.set(on);
                if on && !self.load_on {
                    self.load_on = true;
                    self.io.say(&format!("EVENT t={t} load on"));
                }
            }
            Hand::Small { on } => {
                // The mark is for the address handshakes go to: this peer never names one,
                // so it is the endpoint's first.
                if let Some(to) = self.ep.handshake_target(&peer) {
                    self.ep.set_small_path(&peer, &to, on, t);
                }
            }
            Hand::Admit(name, admit) => {
                let mut member = self.member_of(&name);
                apply_admit(&mut member, &admit, self.start.hub);
                self.world.admits.insert(name, admit);
                self.ep.set_member(member, KeyStore::default());
            }
            // §3.5: the same answer as `ADMIT … control-only|yes`; `LEASE` says why.
            Hand::Lease { name, out } => {
                let mut member = self.member_of(&name);
                let admit = if out { "control-only" } else { "yes" };
                apply_admit(&mut member, admit, self.start.hub);
                self.world.admits.insert(name, admit.into());
                self.ep.clock(t);
                self.ep.set_member(member, KeyStore::default());
            }
            Hand::SuspendPeer { name, on } => {
                if !self.start.hub {
                    fail(
                        "unsupported",
                        "HAND SUSPEND peer= at a machine that is not a hub",
                    );
                }
                let mut member = self.member_of(&name);
                let admit = self.world.admits.get(&name).cloned();
                apply_admit(&mut member, admit.as_deref().unwrap_or("yes"), true);
                member.suspended = on;
                self.ep.clock(t);
                if !on {
                    // §3.5: one last `HEAD` (`ctype` 0x10) on each door session with it,
                    // then each door erased. A hub has one door with a member. Its body
                    // is the same in every scenario: control §8.1's 89 bytes with
                    // `epoch` 1, a `head` of 32 bytes of 0x48, and zeros for `reroot`,
                    // `est`, `top` and `frozen`.
                    let mut body = [0u8; 89];
                    body[0] = 1;
                    body[8..40].fill(0x48);
                    let last = ControlOut {
                        ctype: 0x10,
                        body: &body,
                    };
                    let id = member.peer_id;
                    let _ = self
                        .ep
                        .send_control(&P, &id, &last, t, &mut self.pull, &mut out);
                }
                self.ep.set_member(member, KeyStore::default());
                if !on {
                    // The door's erasure is owed with the endpoint's next output: it is
                    // written at this instant, after the `HEAD` that was sent first.
                    self.emit(t, out);
                    out = self.ep.tick(&P, t, &mut self.pull);
                }
            }
            Hand::SuspendMe(on) => {
                self.ep.clock(t);
                self.ep.set_suspended(on);
            }
            Hand::Restart { keep } => {
                let kept = keep.then(|| {
                    let k = self.ep.stored_keys(&peer);
                    let current = k
                        .as_ref()
                        .and_then(|k| k.current.as_ref())
                        .map(|key| StoredKey::loaded(&P, Zeroizing::new(**key)));
                    let previous = k
                        .as_ref()
                        .and_then(|k| k.previous.as_ref())
                        .map(|key| StoredKey::loaded(&P, Zeroizing::new(**key)));
                    KeyStore::new(current, previous)
                });
                let (ep, primary, principals) = build(
                    &self.world,
                    &self.start,
                    &mut self.pull,
                    Rc::clone(&self.force_load),
                    Rc::clone(&self.seen_load),
                    Some(kept.unwrap_or_default()),
                    t,
                );
                self.restarted.set(true);
                self.ep = ep;
                self.primary = primary;
                self.principals = principals;
                self.current.clear();
                self.phases.clear();
                self.small = false;
                self.cookie = None;
                self.pk = None;
            }
        }
        self.emit(t, out);
    }

    /// The timers due at `t`, and the housekeeping whose time has come (§3.6 step 3).
    fn timers(&mut self, t: u64) {
        let mut idle_passes = 0;
        for pass in 0.. {
            if pass > 10_000 {
                fail("timers", &format!("a deadline at {t} ms never passes"));
            }
            let due = self.ep.next_deadline().is_some_and(|d| d <= t);
            if !due {
                break;
            }
            test_hooks::reset();
            let out = self.ep.tick(&P, t, &mut self.pull);
            let quiet = out.send.is_empty();
            self.emit(t, out);
            if quiet {
                idle_passes += 1;
                // Asked twice at one instant with nothing to do: whatever stays due is
                // housekeeping that has nothing left to forget.
                if idle_passes >= 2 {
                    break;
                }
            }
        }
    }

    /// §10's step (0) (INTEROP.md §3.6, §5): at the start of every turn, before its
    /// datagrams and its timers, the `bk`/`rk` rotations due by now, on the endpoint's
    /// own fixed schedule. It draws nothing when none is due.
    fn housekeeping(&mut self, t: u64) {
        test_hooks::reset();
        self.ep.housekeeping(t, &mut self.pull);
        self.emit(t, Output::default());
    }

    /// The next rotation after `t`: every 120 s from the `START` or the last
    /// `HAND RESTART` (§4.4, §4.6; INTEROP.md §5 counts it in `next=`).
    fn next_rotation(&self, t: u64) -> u64 {
        let since = t.saturating_sub(self.last_rotation);
        self.last_rotation + (since / ROTATION_MS + 1) * ROTATION_MS
    }

    /// `TURN t=<ms> recv=<n>` (§3.6).
    fn turn(&mut self, t: u64, n: usize) {
        self.last_turn.set(t);
        self.housekeeping(t);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = vec![0u8; 65_536];
        let mut unmapped = None;
        for _ in 0..n {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                fail("recv", &format!("fewer than {n} datagrams in 2 s"));
            }
            self.sock
                .set_read_timeout(Some(left))
                .unwrap_or_else(|e| fail("recv", &e.to_string()));
            let (len, real) = match self.sock.recv_from(&mut buf) {
                Ok(got) => got,
                Err(_) => fail("recv", &format!("fewer than {n} datagrams in 2 s")),
            };
            match self.logical_of(real) {
                Some(from) => {
                    let bytes = buf[..len].to_vec();
                    self.datagram(t, &bytes, from);
                }
                None => unmapped = Some(real),
            }
        }
        if let Some(real) = unmapped {
            fail("unmapped", &format!("a datagram from {real}"));
        }
        for hand in std::mem::take(&mut self.queued) {
            self.hand(t, hand);
        }
        self.timers(t);
        // §10's timers (INTEROP.md §5): the peers' and the rotation's; never the
        // tables' and the gate's forgetting.
        let next = self
            .ep
            .timers_deadline()
            .map_or(self.next_rotation(t), |d| d.min(self.next_rotation(t)));
        self.io.say(&format!("END t={t} next={next}"));
    }

    /// `HELD` (§3.8): the responder, then each handshake, each session, the pair key.
    fn held(&self, t: u64) {
        // The responder keeps nothing of a handshake it answered (§4.2, §4.4): only its
        // biscuit key, the stated exception.
        let mut lines = vec!["HELD responder bk".to_string()];
        let views: Vec<_> = self
            .principals
            .iter()
            .filter_map(|p| Some((*p, self.ep.peer_view(p, t)?)))
            .collect();
        for (_, view) in &views {
            if let Some(index) = view.attempt {
                let mut words = view.handshake_words.clone().unwrap_or_default();
                if let Some(s) = view.awaiting {
                    words.extend(s.held_words());
                }
                lines.push(format!("HELD handshake {} {}", idx(index), words.join(" ")));
            }
        }
        for (_, view) in &views {
            for s in view.sessions.all() {
                lines.push(format!(
                    "HELD session {} {}",
                    idx(s.local_index()),
                    s.held_words().join(" ")
                ));
            }
        }
        for (principal, view) in &views {
            if *principal == self.primary {
                lines.push(format!("HELD pairkey {}", view.pair_words.join(" ")));
            }
        }
        for line in lines {
            self.io.say(&line);
        }
    }

    fn status(&self) {
        let hand = self.ep.hand_given_starts(&self.primary).unwrap_or(0);
        self.io
            .say(&format!("STATUS load_rate={}", self.start.load_rate));
        // k5-p measures no rate: it is given (gate.rs, `RealGate::with_load_rate`).
        self.io.say("STATUS load_rate_measured=0");
        self.io.say(&format!("STATUS hand_handshakes={hand}"));
        self.io.say(&format!("STATUS alarms={}", self.alarms));
    }

    /// The wall clock (§3.6): its own clock and its own reading of the socket.
    fn run_wall(&mut self) -> ! {
        let zero = Instant::now();
        let mut buf = vec![0u8; 65_536];
        self.sock
            .set_read_timeout(Some(Duration::from_millis(2)))
            .unwrap_or_else(|e| fail("recv", &e.to_string()));
        loop {
            let now = || zero.elapsed().as_millis() as u64;
            while let Some(line) = self.io.try_next() {
                let words: Vec<&str> = line.split_whitespace().collect();
                match words.first().copied() {
                    Some("HAND") => {
                        let hand = parse_hand(&words[1..]);
                        self.hand(now(), hand);
                    }
                    Some("ADMIT") => {
                        self.hand(now(), Hand::Admit(words[1].into(), words[2].into()));
                        self.io.say("OK");
                        continue;
                    }
                    Some("SYNC") => {}
                    Some("HELD") => self.held(now()),
                    Some("STATUS") => self.status(),
                    Some("QUIT") => {
                        self.io.say("OK");
                        std::process::exit(0);
                    }
                    _ => {
                        self.io.say(&format!("ERR unsupported {line}"));
                        continue;
                    }
                }
                self.io.say("OK");
            }
            self.housekeeping(now());
            if let Ok((len, real)) = self.sock.recv_from(&mut buf) {
                match self.logical_of(real) {
                    Some(from) => {
                        let bytes = buf[..len].to_vec();
                        self.datagram(now(), &bytes, from);
                    }
                    None => fail("unmapped", &format!("a datagram from {real}")),
                }
            }
            self.timers(now());
        }
    }
}

fn parse_hand(words: &[&str]) -> Hand {
    let f = fields(words);
    let onoff = |w: Option<&&str>| match w.copied() {
        Some("on") => true,
        Some("off") => false,
        _ => fail("syntax", "on or off"),
    };
    match words.first().copied() {
        Some("HANDSHAKE") => Hand::Handshake,
        Some("SEND") => Hand::Send {
            lane: num(&f, "lane"),
            class: num(&f, "class"),
            data: unhex(field(&f, "data")).unwrap_or_else(|| fail("syntax", "data=")),
        },
        Some("CONTROL") => {
            if f.contains_key("session") {
                fail(
                    "unsupported",
                    "HAND CONTROL session=: k5-p picks the session",
                );
            }
            Hand::Control {
                ctype: arr::<1>(field(&f, "ctype"), "ctype")[0],
                body: unhex(field(&f, "body")).unwrap_or_else(|| fail("syntax", "body=")),
            }
        }
        Some("PHASE") => Hand::Phase {
            lane: num(&f, "lane"),
        },
        Some("REFRESH") => Hand::Refresh,
        Some("LOAD") => Hand::Load(onoff(words.get(1))),
        Some("SMALL") => Hand::Small {
            on: onoff(words.iter().find(|w| **w == "on" || **w == "off")),
        },
        Some("ADMIT") => Hand::Admit(words[1].into(), words[2].into()),
        Some("LEASE") => Hand::Lease {
            out: match words.get(1).copied() {
                Some("out") => true,
                Some("back") => false,
                _ => fail("syntax", "out or back"),
            },
            name: f
                .get("peer")
                .cloned()
                .unwrap_or_else(|| fail("syntax", "LEASE peer=")),
        },
        Some("SUSPEND") if words.get(1).copied() == Some("me") => {
            Hand::SuspendMe(onoff(words.get(2)))
        }
        Some("SUSPEND") => Hand::SuspendPeer {
            name: f
                .get("peer")
                .cloned()
                .unwrap_or_else(|| fail("syntax", "SUSPEND peer=")),
            on: onoff(words.get(2)),
        },
        Some("RESTART") => Hand::Restart {
            keep: field(&f, "keep_keys") == "1",
        },
        _ => fail("unsupported", &format!("HAND {}", words.join(" "))),
    }
}

fn main() {
    // The protocol code's hooks report to this thread from now on.
    test_hooks::listen(true);
    let io = Io::start();
    let mut world = World::default();
    let mut machine: Option<Machine> = None;
    while let Some(line) = io.next() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(&command) = words.first() else {
            continue;
        };
        match command {
            "HELLO" => {
                if words.get(1) != Some(&"1") {
                    fail("version", "only version 1");
                }
                io.say(&format!(
                    "HELLO k5p-interop 1 impl=k5-p version={}",
                    env!("CARGO_PKG_VERSION")
                ));
            }
            "NETWORK" | "IDENTITY" | "MEMBER" | "HUB" | "PAIRKEY" | "INVITE" | "MAP"
                if machine.is_none() =>
            {
                world.take(&words);
            }
            "ADMIT" if machine.is_none() => world.take(&words),
            "ADMIT" => {
                let m = machine.as_mut().expect("started");
                m.queued.push(Hand::Admit(words[1].into(), words[2].into()));
            }
            "START" => {
                let f = fields(&words);
                let offered: u8 = num(&f, "lanes_offered");
                let max: u8 = num(&f, "lanes_max");
                if offered != max {
                    fail("unsupported", "lanes_offered and lanes_max differ");
                }
                // K5P draft 88: no setting chooses the suite, so `suite=` is refused.
                if f.contains_key("suite") {
                    fail(
                        "unsupported",
                        "suite= is not a setting: give suites= and peer_suites= (§4.1)",
                    );
                }
                let join = f.get("join").cloned();
                let peer_suites = match field(&f, "peer_suites") {
                    "-" if join.is_some() => None,
                    "-" => fail("syntax", "peer_suites=- without join="),
                    list => Some(suites_list("peer_suites", list)),
                };
                let start = Start {
                    me: field(&f, "me").into(),
                    peer: field(&f, "peer").into(),
                    suites: suites_list("suites", field(&f, "suites")),
                    peer_suites,
                    lanes: max,
                    hub: field(&f, "hub") == "1",
                    load_rate: num(&f, "load_rate"),
                    wall: field(&f, "clock") == "wall",
                    logical: addr(field(&f, "logical")),
                    join,
                };
                let m = Machine::new(Rc::clone(&io), world.clone(), start);
                let port = m.sock.local_addr().map(|a| a.port()).unwrap_or(0);
                io.say(&format!("READY port={port}"));
                io.say("OK");
                let wall = m.start.wall;
                machine = Some(m);
                if wall {
                    machine.as_mut().expect("just made").run_wall();
                }
                continue;
            }
            "TURN" => {
                let m = machine
                    .as_mut()
                    .unwrap_or_else(|| fail("order", "TURN before START"));
                let f = fields(&words);
                m.turn(num(&f, "t"), num(&f, "recv"));
                continue;
            }
            "HAND" => {
                let m = machine
                    .as_mut()
                    .unwrap_or_else(|| fail("order", "HAND before START"));
                m.queued.push(parse_hand(&words[1..]));
            }
            "HELD" => {
                let m = machine
                    .as_ref()
                    .unwrap_or_else(|| fail("order", "HELD before START"));
                // Read at the instant of the last turn: nothing has moved since.
                m.held(m.ep_clock());
            }
            "STATUS" => {
                let m = machine
                    .as_ref()
                    .unwrap_or_else(|| fail("order", "STATUS before START"));
                m.status();
            }
            "SYNC" => {}
            "QUIT" => {
                io.say("OK");
                std::process::exit(0);
            }
            _ => {
                io.say(&format!("ERR unsupported {command}"));
                continue;
            }
        }
        io.say("OK");
    }
}

impl Machine {
    /// The latest instant this machine has been given.
    fn ep_clock(&self) -> u64 {
        self.last_turn.get()
    }
}
