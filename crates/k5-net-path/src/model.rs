//! A small world for testing path managers: machines with local addresses on LANs, NATs,
//! hubs, relayed paths, links that break, and an attacker who records every datagram on
//! the public network and can replay it, reorder it and forward it from any address.
//!
//! K5P is abstracted: a session is made by fiat at both ends; a sealed packet is
//! `(session, sender, lane, counter, content)`, which only a session's two ends can make;
//! a receiver accepts it once, and only if it holds the session (§0: a replay never
//! arrives). The path manager sees exactly the events the data loop would give it.
//!
//! **The oracle** checks the properties of `spec/k5p-paths-v1.md` §12 as the world runs.
//! Each is stated from §12's sentence and from what the world knows to be true (which
//! datagram really reached which machine), never from the rule under test. A violation
//! is returned as an error naming the property.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::addr::Addr;
use crate::wire::{self, Probe, Record};
use crate::*;

/// A deterministic generator (SplitMix64): the model's and the tests' only randomness.
#[derive(Clone, Debug)]
pub struct Rng(pub u64);

impl Rng {
    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n` (0 if `n` is 0).
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    /// True one time in `n`.
    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

impl Random for Rng {
    fn fill(&mut self, out: &mut [u8]) {
        for c in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
    }
}

/// What a sealed packet carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// A probe's plaintext.
    Probe(Vec<u8>),
    /// An IP packet of this many plaintext bytes.
    Ip(usize),
    /// A control message.
    Control(u8, Vec<u8>),
}

/// A sealed packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The session, by its index in [`World::sessions`].
    pub sess: usize,
    /// The node that sealed it.
    pub from: usize,
    /// Its lane byte.
    pub lane: u8,
    /// Its counter.
    pub counter: u64,
    /// What it carries.
    pub content: Content,
}

impl Sealed {
    /// The K5P packet's length.
    pub fn len(&self) -> usize {
        32 + match &self.content {
            Content::Probe(p) => p.len(),
            Content::Ip(n) => n.next_multiple_of(16),
            Content::Control(_, b) => (14 + b.len()).next_multiple_of(16),
        }
    }

    /// Never true.
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// A datagram on the network.
#[derive(Clone, Debug)]
pub struct Datagram {
    /// A number of its own.
    pub uid: u64,
    /// Where it says it came from.
    pub src: Addr,
    /// Where it goes.
    pub dst: Addr,
    /// "Don't fragment".
    pub df: Df,
    /// The sealed packet.
    pub sealed: Sealed,
    /// Made by the attacker (a copy), not by the machine that sealed it.
    pub injected: bool,
    /// The address it was sent to, before any NAT changed it.
    pub sent_to: Addr,
    /// The LAN it is on now.
    pub lan: u32,
}

/// How a NAT maps (RFC 4787).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    /// One public port per inside socket.
    PerSocket,
    /// One public port per inside socket and destination.
    PerDestination,
}

/// What a NAT lets in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    /// Anything to a mapped port.
    Any,
    /// From an IP the mapping has sent to.
    Ip,
    /// From the exact address the mapping has sent to.
    Port,
}

#[derive(Clone, Debug)]
struct NatEntry {
    inside: (Addr, u32),
    dst: Option<Addr>,
    port: u16,
    sent_to: Vec<Addr>,
    last: u64,
}

/// A NAT between LANs and the public network (LAN 0). A LAN with no NAT is routed: its
/// addresses are public.
#[derive(Clone, Debug)]
pub struct Nat {
    /// The LANs behind it (more than one: a carrier NAT).
    pub lans: Vec<u32>,
    /// Its public IP.
    pub public: [u8; 16],
    /// How it maps.
    pub mapping: Mapping,
    /// What it lets in.
    pub filter: Filter,
    /// How long an unused mapping lasts.
    pub timeout_ms: u64,
    entries: Vec<NatEntry>,
    next_port: u16,
}

impl Nat {
    /// A NAT for `lans` with public IP `public`.
    pub fn new(lans: &[u32], public: [u8; 16], mapping: Mapping, filter: Filter) -> Nat {
        Nat {
            lans: lans.to_vec(),
            public,
            mapping,
            filter,
            timeout_ms: 120_000,
            entries: Vec::new(),
            next_port: 40_000,
        }
    }

    fn out(&mut self, inside: (Addr, u32), dst: Addr, now: u64) -> Addr {
        self.entries
            .retain(|e| now.saturating_sub(e.last) < self.timeout_ms);
        let key = match self.mapping {
            Mapping::PerSocket => None,
            Mapping::PerDestination => Some(dst),
        };
        let e = match self
            .entries
            .iter()
            .position(|e| e.inside == inside && e.dst == key)
        {
            Some(i) => &mut self.entries[i],
            None => {
                self.next_port = self.next_port.wrapping_add(1).max(1024);
                self.entries.push(NatEntry {
                    inside,
                    dst: key,
                    port: self.next_port,
                    sent_to: Vec::new(),
                    last: now,
                });
                self.entries.last_mut().expect("just pushed")
            }
        };
        e.last = now;
        if !e.sent_to.contains(&dst) {
            e.sent_to.push(dst);
        }
        Addr {
            ip: self.public,
            port: e.port,
        }
    }

    fn inbound(&mut self, port: u16, src: Addr, now: u64) -> Option<(Addr, u32)> {
        self.entries
            .retain(|e| now.saturating_sub(e.last) < self.timeout_ms);
        let e = self.entries.iter().find(|e| e.port == port)?;
        let ok = match self.filter {
            Filter::Any => true,
            Filter::Ip => e.sent_to.iter().any(|a| a.ip == src.ip),
            Filter::Port => e.sent_to.contains(&src),
        };
        ok.then_some(e.inside)
    }

    /// The public address it shows for `inside`, if mapped (tests).
    pub fn mapped(&self, inside: Addr) -> Option<Addr> {
        self.entries
            .iter()
            .find(|e| e.inside.0 == inside)
            .map(|e| Addr {
                ip: self.public,
                port: e.port,
            })
    }
}

/// One machine.
#[derive(Clone, Debug)]
pub struct Node {
    /// Its `peer_id`.
    pub id: PeerId,
    /// Whether it is a hub.
    pub hub: bool,
    /// Its path manager.
    pub pm: PathManager,
    /// Its local addresses, with their LANs.
    pub locals: Vec<(Local, u32)>,
    /// Its randomness.
    pub rng: Rng,
    /// The hint its key store holds, per peer.
    pub hints: BTreeMap<PeerId, Hint>,
    /// The addresses whose `small_path` mark is set.
    pub small: BTreeSet<Addr>,
    /// Control messages waiting for a path: (peer, session, ctype, body).
    pub control_queue: VecDeque<(PeerId, u32, u8, Vec<u8>)>,
    /// Rewrites `observed` in its responses (a lying hub), by this function of the
    /// true value and the time.
    pub lie: Option<fn(Addr, u64) -> Addr>,
    /// Data packets it was given by the network, per peer.
    pub ip_in: BTreeMap<PeerId, u64>,
}

/// A session as the world knows it.
#[derive(Clone, Debug)]
pub struct SimSession {
    /// The two nodes.
    pub ends: [usize; 2],
    /// Each end's index for it.
    pub idx: [u32; 2],
    /// Its kind.
    pub kind: SessionKind,
    /// Its `lanes_agreed`.
    pub lanes: u8,
    /// Still held at both ends.
    pub alive: bool,
    counters: [[u64; 8]; 2],
}

/// A relayed path as the world knows it.
#[derive(Clone, Debug)]
pub struct SimRelay {
    /// The two members.
    pub ends: [usize; 2],
    /// Each end's id for it.
    pub ids: [RelayId; 2],
    /// The hub.
    pub hub: usize,
    /// The lane.
    pub lane: u8,
    /// Still granted.
    pub up: bool,
}

/// A link that is down: datagrams between these LANs are lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    /// One LAN.
    pub a: u32,
    /// The other.
    pub b: u32,
    /// Lost until.
    pub until: u64,
    /// Only data packets are lost; probes pass (PB12).
    pub data_only: bool,
}

/// One table's list in force, as the oracle works it out from what the harness delivered
/// (§7.1): the accepted list, on which session and with which `gen`, and the lists it
/// replaced, each with when.
#[derive(Clone, Debug, Default)]
struct Lists {
    /// The session (the world's number) of the accepted list, and its `gen`.
    sess: usize,
    generation: u32,
    /// The accepted list.
    records: BTreeSet<Record>,
    /// The lists it replaced: (the list, when it was replaced).
    older: Vec<(BTreeSet<Record>, u64)>,
    /// When the first list of this table was accepted.
    first_at: u64,
}

/// A replaced list may still be the one a manager acts on this long: at most one list is
/// applied per 5 seconds (§7.1).
const REPLACED_MS: u64 = 5_000;
/// A kept path lives this long on what it heard (§7.1, d9).
const KEPT_MS: u64 = 30_000;

/// What the oracle has seen.
#[derive(Clone, Debug, Default)]
pub struct Oracle {
    /// Requests sent: token -> (node, peer, session index, via, time).
    requests: BTreeMap<[u8; 8], (usize, PeerId, usize, Via, u64)>,
    /// For each request token, the address the copy its peer accepted was sent to.
    accepted_copy: BTreeMap<[u8; 8], Addr>,
    /// Token round trips (§12's sense): a request sent on `via` under a session whose
    /// token came back in an authentic response under the same session. (node, peer,
    /// class, via); class `None` for the pair table (normal sessions), `Some(session)`
    /// for a limited one.
    round_trips: BTreeSet<(usize, PeerId, Option<usize>, Via)>,
    /// Round trips in which the request really crossed `via`: the copy the peer accepted
    /// was one sent to the path's address, not one carried on from elsewhere (§13).
    real_trips: BTreeSet<(usize, PeerId, Option<usize>, Via)>,
    /// IPs each node has had a token round trip with.
    rt_ips: BTreeSet<(usize, [u8; 16])>,
    /// Probe requests to IPs with no real round trip: (node, ip) -> send times.
    unvalidated_requests: BTreeMap<(usize, [u8; 16]), VecDeque<u64>>,
    /// Distinct authentic requests that arrived from an address, per node.
    requests_from: BTreeMap<(usize, Addr), u64>,
    /// Responses sent to an address, per node.
    responses_to: BTreeMap<(usize, Addr), u64>,
    /// Records each node was genuinely sent by each peer, per class.
    listed: BTreeMap<(usize, PeerId, Option<usize>), BTreeSet<Record>>,
    /// The list in force for each node, peer and class (`None`: the pair table; `Some(s)`:
    /// limited session `s`), from the lists the harness delivered (§7.1).
    lists: BTreeMap<(usize, PeerId, Option<usize>), Lists>,
    /// When something last authenticated at a node from an address, on a session of a
    /// class: (node, peer, class, lane, remote address) to the time.
    heard: BTreeMap<(usize, PeerId, Option<usize>, u8, Addr), u64>,
    /// Addresses an initiator's RESP came from, recorded by the harness.
    resp_addrs: BTreeSet<(usize, PeerId, LocalId, Addr)>,
    /// The first violation.
    pub violation: Option<String>,
    /// Every property violated (its name, "PA1" … "PA8"), with how often.
    pub violated: BTreeMap<String, u64>,
    /// Checks made, by property (PA1 … PA8 at 1 … 8; §13's claim at 9), so a test can see
    /// each was exercised.
    pub checked: [u64; 10],
    /// PA3: paths (and sends on them) judged whose record had left the list in force: the
    /// check of kept paths was reached.
    pub withdrawn_judged: u64,
    /// Of those, paths judged as kept: not Probing, and heard from in the last 30 s.
    pub kept_judged: u64,
    /// The limit of 4 direct paths was judged on a limited table that held 4 (d11, §1).
    pub limit_judged: u64,
}

impl Oracle {
    fn fail(&mut self, what: String) {
        let name = what.split(':').next().unwrap_or("").to_string();
        *self.violated.entry(name).or_default() += 1;
        if self.violation.is_none() {
            self.violation = Some(what);
        }
    }
}

/// The world.
#[derive(Clone, Debug)]
pub struct World {
    /// Now.
    pub now: u64,
    /// The machines.
    pub nodes: Vec<Node>,
    /// The sessions.
    pub sessions: Vec<SimSession>,
    /// The relayed paths.
    pub relays: Vec<SimRelay>,
    /// The NATs.
    pub nats: Vec<Nat>,
    /// Links that are down.
    pub cuts: Vec<Cut>,
    /// The largest datagram (UDP payload) a LAN pair carries whole: (lan, lan, size).
    pub mtus: Vec<(u32, u32, usize)>,
    /// Fragments are dropped.
    pub drop_fragments: bool,
    /// Datagrams in flight: (delivery time, datagram).
    pub net: Vec<(u64, Datagram)>,
    /// What the attacker recorded (the public network), newest last, at most 4096.
    pub recorded: VecDeque<Datagram>,
    /// Datagrams that reached an address no node owns, by IP.
    pub stray: BTreeMap<[u8; 16], Vec<(u64, usize, bool)>>,
    /// The latency of one datagram.
    pub latency: u64,
    /// The hubs that relay (a hub not listed here relays nothing).
    pub hubs_up: bool,
    /// The oracle.
    pub oracle: Oracle,
    /// Seen counters, per (session, sender, lane).
    seen: BTreeSet<(usize, usize, u8, u64)>,
    next_uid: u64,
    next_index: u32,
    next_relay: u32,
    actions: Vec<Action>,
}

/// The ctype range of this file.
fn ours(ctype: u8) -> bool {
    wire::CTYPES.contains(&ctype)
}

impl World {
    /// An empty world at time 0.
    pub fn new() -> World {
        World {
            now: 0,
            nodes: Vec::new(),
            sessions: Vec::new(),
            relays: Vec::new(),
            nats: Vec::new(),
            cuts: Vec::new(),
            mtus: Vec::new(),
            drop_fragments: false,
            net: Vec::new(),
            recorded: VecDeque::new(),
            stray: BTreeMap::new(),
            latency: 5,
            hubs_up: true,
            oracle: Oracle::default(),
            seen: BTreeSet::new(),
            next_uid: 1,
            next_index: 0x100,
            next_relay: 1,
            actions: Vec::new(),
        }
    }

    /// Adds a machine with the given addresses (each with its lane and LAN). Returns its
    /// number.
    pub fn add_node(
        &mut self,
        id_byte: u8,
        hub: bool,
        cfg: Config,
        addrs: &[(u8, Addr, u8, u32)],
    ) -> usize {
        let mut id = [0u8; 16];
        id[0] = id_byte;
        let locals: Vec<(Local, u32)> = addrs
            .iter()
            .enumerate()
            .map(|(k, (lane, addr, prefix, lan))| {
                (
                    Local {
                        id: LocalId(k as u16 + 1),
                        lane: *lane,
                        addr: *addr,
                        prefix: *prefix,
                        kind: IfaceKind::Normal,
                    },
                    *lan,
                )
            })
            .collect();
        let n = self.nodes.len();
        self.nodes.push(Node {
            id,
            hub,
            pm: PathManager::new(Config { hub, ..cfg }),
            locals,
            rng: Rng(0x5eed_0000 + u64::from(id_byte)),
            hints: BTreeMap::new(),
            small: BTreeSet::new(),
            control_queue: VecDeque::new(),
            lie: None,
            ip_in: BTreeMap::new(),
        });
        let set: Vec<Local> = self.nodes[n].locals.iter().map(|(l, _)| *l).collect();
        self.feed(n, Input::Locals(&set));
        n
    }

    /// Gives node `n` an event, then acts on what it asks.
    pub fn feed(&mut self, n: usize, input: Input<'_>) {
        let now = self.now;
        let mut acts = std::mem::take(&mut self.actions);
        acts.clear();
        let mut node = std::mem::replace(&mut self.nodes[n], placeholder());
        node.pm.handle(input, now, &mut node.rng, &mut acts);
        self.nodes[n] = node;
        self.act(n, &mut acts);
        self.actions = acts;
        self.flush_control(n);
    }

    /// Replaces node `n`'s local addresses (§9).
    pub fn set_locals(&mut self, n: usize, addrs: &[(u8, Addr, u8, u32)]) {
        let base = self.nodes[n]
            .locals
            .iter()
            .map(|(l, _)| l.id.0)
            .max()
            .unwrap_or(0);
        let mut locals = Vec::new();
        for (k, (lane, addr, prefix, lan)) in addrs.iter().enumerate() {
            let id = self.nodes[n]
                .locals
                .iter()
                .find(|(l, x)| l.addr == *addr && l.lane == *lane && *x == *lan)
                .map_or(LocalId(base + 1 + k as u16), |(l, _)| l.id);
            locals.push((
                Local {
                    id,
                    lane: *lane,
                    addr: *addr,
                    prefix: *prefix,
                    kind: IfaceKind::Normal,
                },
                *lan,
            ));
        }
        self.nodes[n].locals = locals;
        let set: Vec<Local> = self.nodes[n].locals.iter().map(|(l, _)| *l).collect();
        self.feed(n, Input::Locals(&set));
    }

    /// Tells `a` that `b` is in the roster (and `b` that `a` is).
    pub fn know(&mut self, a: usize, b: usize) {
        for (x, y) in [(a, b), (b, a)] {
            let peer = self.nodes[y].id;
            let hub = self.nodes[y].hub;
            let roster: Vec<Addr> = if hub {
                self.nodes[y].locals.iter().map(|(l, _)| l.addr).collect()
            } else {
                Vec::new()
            };
            let hint = self.nodes[x].hints.get(&peer).map(|h| (*h, 0));
            self.feed(
                x,
                Input::PeerUp {
                    peer,
                    hub,
                    roster: &roster,
                    hint,
                },
            );
        }
    }

    /// Makes a session between `a` and `b`. Returns its number.
    pub fn session(&mut self, a: usize, b: usize, kind: SessionKind, lanes: u8) -> usize {
        let s = self.sessions.len();
        let idx = [self.next_index, self.next_index + 1];
        self.next_index += 2;
        self.sessions.push(SimSession {
            ends: [a, b],
            idx,
            kind,
            lanes,
            alive: true,
            counters: [[0; 8]; 2],
        });
        for (k, x) in [a, b].into_iter().enumerate() {
            let peer = self.nodes[[b, a][k]].id;
            let session = idx[k];
            self.feed(
                x,
                Input::SessionUp {
                    peer,
                    session,
                    kind,
                    lanes,
                },
            );
        }
        s
    }

    /// Ends a session at both ends.
    pub fn end(&mut self, s: usize) {
        if !self.sessions[s].alive {
            return;
        }
        self.sessions[s].alive = false;
        let [a, b] = self.sessions[s].ends;
        // The oracle's lists: a limited table goes with its session; the pair table's
        // with the last normal session between the two (§7.1).
        let normal_left = self.normal_between(a, b).is_some();
        for (x, y) in [(a, b), (b, a)] {
            let peer = self.nodes[y].id;
            self.oracle.lists.remove(&(x, peer, Some(s)));
            if !normal_left {
                self.oracle.lists.remove(&(x, peer, None));
            }
        }
        for (k, x) in [a, b].into_iter().enumerate() {
            let peer = self.nodes[[b, a][k]].id;
            let session = self.sessions[s].idx[k];
            self.feed(x, Input::SessionDown { peer, session });
        }
    }

    /// Grants a relayed path between `a` and `b` through `hub` on `lane`.
    pub fn relay(&mut self, a: usize, b: usize, hub: usize, lane: u8) -> usize {
        let r = self.relays.len();
        let ids = [RelayId(self.next_relay), RelayId(self.next_relay + 1)];
        self.next_relay += 2;
        self.relays.push(SimRelay {
            ends: [a, b],
            ids,
            hub,
            lane,
            up: true,
        });
        let hub_id = self.nodes[hub].id;
        for (k, x) in [a, b].into_iter().enumerate() {
            let peer = self.nodes[[b, a][k]].id;
            let relay = ids[k];
            self.feed(
                x,
                Input::RelayUp {
                    peer,
                    relay,
                    hub: hub_id,
                    lane,
                    size: 1422,
                },
            );
        }
        r
    }

    /// Closes a relayed path.
    pub fn unrelay(&mut self, r: usize) {
        self.relays[r].up = false;
        let [a, b] = self.relays[r].ends;
        for (k, x) in [a, b].into_iter().enumerate() {
            let peer = self.nodes[[b, a][k]].id;
            let relay = self.relays[r].ids[k];
            self.feed(x, Input::RelayDown { peer, relay });
        }
    }

    /// The session number of a node's index for it.
    pub fn sess_of(&self, n: usize, idx: u32) -> Option<usize> {
        self.sessions.iter().position(|s| {
            s.alive && ((s.ends[0] == n && s.idx[0] == idx) || (s.ends[1] == n && s.idx[1] == idx))
        })
    }

    fn end_of(&self, s: usize, n: usize) -> usize {
        usize::from(self.sessions[s].ends[1] == n)
    }

    fn node_of(&self, id: &PeerId) -> Option<usize> {
        self.nodes.iter().position(|x| x.id == *id)
    }

    /// The newest alive normal session between `a` and `b`.
    pub fn normal_between(&self, a: usize, b: usize) -> Option<usize> {
        self.sessions
            .iter()
            .enumerate()
            .rev()
            .find(|(_, s)| s.alive && s.kind.is_normal() && (s.ends == [a, b] || s.ends == [b, a]))
            .map(|(i, _)| i)
    }

    fn lan_of(&self, n: usize, local: LocalId) -> Option<(Addr, u32)> {
        self.nodes[n]
            .locals
            .iter()
            .find(|(l, _)| l.id == local)
            .map(|(l, lan)| (l.addr, *lan))
    }

    fn mtu_between(&self, a: u32, b: u32) -> usize {
        self.mtus
            .iter()
            .find(|(x, y, _)| (*x == a && *y == b) || (*x == b && *y == a))
            .map_or(1472, |(_, _, m)| *m)
    }

    fn cut(&self, a: u32, b: u32, data: bool) -> bool {
        self.cuts.iter().any(|c| {
            ((c.a == a && c.b == b) || (c.a == b && c.b == a))
                && self.now < c.until
                && (!c.data_only || data)
        })
    }

    /// Seals and sends from node `n` (session `s`) on `via`: also what a party holding a
    /// session's keys can send of its own accord (an attacker with only a peer's X25519
    /// key, on its restricted session).
    pub fn emit(&mut self, n: usize, s: usize, lane: u8, via: Via, df: Df, content: Content) {
        let e = self.end_of(s, n);
        let ctr = &mut self.sessions[s].counters[e][usize::from(lane.min(7))];
        let counter = *ctr;
        *ctr += 1;
        let sealed = Sealed {
            sess: s,
            from: n,
            lane,
            counter,
            content,
        };
        self.emit_sealed(n, via, df, sealed);
    }

    fn emit_sealed(&mut self, n: usize, via: Via, df: Df, sealed: Sealed) {
        match via {
            Via::Direct { local, remote } => {
                let Some((src, lan)) = self.lan_of(n, local) else {
                    return;
                };
                let uid = self.next_uid;
                self.next_uid += 1;
                let d = Datagram {
                    uid,
                    src,
                    dst: remote,
                    df,
                    sealed,
                    injected: false,
                    sent_to: remote,
                    lan,
                };
                self.route(d);
            }
            Via::Relayed(id) => {
                if !self.hubs_up {
                    return;
                }
                let Some(r) = self
                    .relays
                    .iter()
                    .find(|r| r.up && (r.ids[0] == id || r.ids[1] == id))
                else {
                    return;
                };
                let k = usize::from(r.ids[1] == id);
                let to = r.ends[1 - k];
                if r.ends[k] != n {
                    return;
                }
                let their = r.ids[1 - k];
                let at = self.now + 2 * self.latency;
                let uid = self.next_uid;
                self.next_uid += 1;
                self.net.push((
                    at,
                    Datagram {
                        uid,
                        src: Addr::ZERO,
                        dst: Addr {
                            ip: [0xEE; 16],
                            port: u16::try_from(to).unwrap_or(0),
                        },
                        df: Df::Set,
                        sealed,
                        injected: false,
                        sent_to: Addr::ZERO,
                        lan: u32::MAX - their.0,
                    },
                ));
            }
        }
    }

    fn natted(&self, lan: u32) -> Option<usize> {
        self.nats.iter().position(|x| x.lans.contains(&lan))
    }

    /// The LAN of a node that owns `addr` and is reachable at it from the public network.
    fn public_owner_lan(&self, addr: &Addr) -> Option<u32> {
        self.nodes
            .iter()
            .flat_map(|x| x.locals.iter())
            .find(|(l, lan)| l.addr == *addr && self.natted(*lan).is_none())
            .map(|(_, lan)| *lan)
    }

    /// Sends a datagram on its way from its LAN: NAT, links, sizes.
    fn route(&mut self, mut d: Datagram) {
        let data = matches!(d.sealed.content, Content::Ip(_));
        let size = d.sealed.len();
        let from_lan = d.lan;
        let now = self.now;
        let same_lan = self.nodes.iter().any(|x| {
            x.locals
                .iter()
                .any(|(l, lan)| l.addr == d.dst && *lan == from_lan)
        });
        let (to_lan, inbound_nat) = if same_lan {
            (from_lan, false)
        } else {
            // Out through the LAN's NAT, if it has one.
            if let Some(k) = self.natted(from_lan) {
                d.src = self.nats[k].out((d.src, from_lan), d.dst, now);
            }
            match self.nats.iter().find(|x| x.public == d.dst.ip) {
                Some(nat) => (nat.lans[0], true),
                None => (self.public_owner_lan(&d.dst).unwrap_or(0), false),
            }
        };
        if self.cut(from_lan, to_lan, data) {
            return;
        }
        let mtu = self.mtu_between(from_lan, to_lan);
        if size > mtu && (d.df == Df::Set || self.drop_fragments) {
            return;
        }
        if !same_lan && !d.injected {
            self.recorded.push_back(d.clone());
            if self.recorded.len() > 4096 {
                self.recorded.pop_front();
            }
        }
        // On the public network until a NAT lets it in.
        d.lan = if inbound_nat { 0 } else { to_lan };
        self.net.push((self.now + self.latency, d));
    }

    /// The attacker sends a copy of a recorded datagram from `src` to `dst`, at once.
    pub fn inject(&mut self, mut d: Datagram, src: Addr, dst: Addr) {
        d.src = src;
        d.dst = dst;
        d.sent_to = dst;
        d.injected = true;
        d.lan = 0;
        d.uid = self.next_uid;
        self.next_uid += 1;
        self.net.push((self.now + 1, d));
    }

    fn deliver(&mut self, d: Datagram) {
        let now = self.now;
        // Relayed: straight to the member.
        if d.dst.ip == [0xEE; 16] {
            let n = usize::from(d.dst.port);
            let their = RelayId(u32::MAX - d.lan);
            self.receive(n, d, Via::Relayed(their));
            return;
        }
        let mut d = d;
        if d.lan == 0
            && let Some(k) = self.nats.iter().position(|x| x.public == d.dst.ip)
        {
            let Some((inside, lan)) = self.nats[k].inbound(d.dst.port, d.src, now) else {
                return;
            };
            d.dst = inside;
            d.lan = lan;
        }
        if d.lan == 0
            && let Some(lan) = self.public_owner_lan(&d.dst)
        {
            d.lan = lan;
        }
        let owner = self.nodes.iter().enumerate().find_map(|(n, x)| {
            x.locals
                .iter()
                .find(|(l, lan)| l.addr == d.dst && *lan == d.lan)
                .map(|(l, _)| (n, l.id))
        });
        match owner {
            Some((n, local)) => {
                let via = Via::Direct {
                    local,
                    remote: d.src,
                };
                self.receive(n, d, via);
            }
            None => {
                let kind = match &d.sealed.content {
                    Content::Probe(p) => p.first().copied().unwrap_or(0) as usize,
                    _ => 0,
                };
                self.stray
                    .entry(d.dst.ip)
                    .or_default()
                    .push((now, kind, d.injected));
            }
        }
    }

    fn receive(&mut self, n: usize, d: Datagram, via: Via) {
        let s = d.sealed.sess;
        let Some(sess) = self.sessions.get(s) else {
            return;
        };
        let e = usize::from(sess.ends[1] == n);
        if !sess.alive || sess.ends[e] != n || sess.ends[1 - e] != d.sealed.from {
            return;
        }
        // K5P's replay window: each counter once.
        if !self
            .seen
            .insert((s, d.sealed.from, d.sealed.lane, d.sealed.counter))
        {
            return;
        }
        let peer = self.nodes[d.sealed.from].id;
        let session = sess.idx[e];
        let normal = sess.kind.is_normal();
        let lane = d.sealed.lane;
        let len = d.sealed.len();
        // PA3's memory: something authenticated at `n` from this address (§7.1, d9).
        if let Via::Direct { remote, .. } = via {
            let class = if normal { None } else { Some(s) };
            self.oracle
                .heard
                .insert((n, peer, class, lane, remote), self.now);
        }
        match d.sealed.content.clone() {
            Content::Probe(pt) => {
                if let Ok(p) = Probe::parse(&pt) {
                    match p {
                        Probe::Request { token, .. } => {
                            self.oracle.accepted_copy.insert(token, d.sent_to);
                            if let Via::Direct { remote, .. } = via {
                                *self.oracle.requests_from.entry((n, remote)).or_default() += 1;
                            }
                        }
                        Probe::Response { token, .. } => {
                            // The token came back under the session it went out on.
                            if let Some((m, rpeer, rs, rvia, _)) =
                                self.oracle.requests.get(&token).copied()
                                && m == n
                                && rs == s
                            {
                                let class = if normal { None } else { Some(s) };
                                self.oracle.round_trips.insert((n, rpeer, class, rvia));
                                if let Via::Direct { remote, .. } = rvia {
                                    self.oracle.rt_ips.insert((n, remote.ip));
                                }
                                // And the request this answers reached the peer at the
                                // address it was sent on: the copy the peer took went to
                                // that address, whoever carried it there.
                                let crossed = match rvia {
                                    Via::Direct { remote, .. } => {
                                        self.oracle.accepted_copy.get(&token) == Some(&remote)
                                    }
                                    Via::Relayed(_) => true,
                                };
                                if crossed {
                                    self.oracle.real_trips.insert((n, rpeer, class, rvia));
                                }
                            }
                        }
                    }
                }
                self.limited_guard(n, s, |w| {
                    w.feed(
                        n,
                        Input::Probe {
                            peer,
                            session,
                            lane,
                            via,
                            len,
                            plaintext: &pt,
                        },
                    )
                });
            }
            Content::Ip(_) => {
                *self.nodes[n].ip_in.entry(peer).or_default() += 1;
                self.limited_guard(n, s, |w| {
                    w.feed(
                        n,
                        Input::Packet {
                            peer,
                            session,
                            lane,
                            via,
                            len,
                            what: Carried::Ip,
                        },
                    )
                });
            }
            Content::Control(ctype, body) => {
                if ctype == wire::CTYPE_CAND
                    && let Ok(c) = wire::Cand::parse(&body)
                {
                    let class = if normal { None } else { Some(s) };
                    self.oracle
                        .listed
                        .entry((n, peer, class))
                        .or_default()
                        .extend(c.records.iter().copied());
                    self.accept_list(n, d.sealed.from, s, &c);
                }
                self.limited_guard(n, s, |w| {
                    w.feed(
                        n,
                        Input::Packet {
                            peer,
                            session,
                            lane,
                            via,
                            len,
                            what: Carried::Control,
                        },
                    );
                    if ours(ctype) {
                        w.feed(
                            n,
                            Input::Control {
                                peer,
                                session,
                                ctype,
                                body: &body,
                            },
                        );
                    }
                });
            }
        }
    }

    /// PA4's second half: an event on a limited session changes nothing of the pair table,
    /// the lists advertised to anyone, or the hint.
    fn limited_guard(&mut self, n: usize, s: usize, f: impl FnOnce(&mut World)) {
        if self.sessions[s].kind.is_normal() {
            f(self);
            return;
        }
        // Timers due now run first, so what follows is the event's alone.
        self.tick_node(n);
        let before = self.pair_snapshot(n);
        f(self);
        let after = self.pair_snapshot(n);
        self.oracle.checked[4] += 1;
        if before != after {
            self.oracle.fail(format!(
                "PA4: an event on limited session {s} changed node {n}'s pair table, lists or hint"
            ));
        }
    }

    fn pair_snapshot(&self, n: usize) -> Vec<String> {
        let node = &self.nodes[n];
        let mut v = Vec::new();
        for p in node.pm.peer_ids() {
            for x in node.pm.paths(&p, self.now) {
                if x.table == Table::Pair {
                    v.push(format!(
                        "{:?} {:?} {:?} {:?} {:?} {:?}",
                        x.id, x.via, x.state, x.tag, x.alive_at, x.size
                    ));
                }
            }
            v.push(format!("{:?}", node.pm.advertised(&p, Table::Pair)));
            v.push(format!("{:?}", node.pm.wanted_list(&p, Table::Pair)));
            v.push(format!("{:?}", node.pm.hint(&p, 0).map(|h| h.0)));
        }
        v
    }

    /// Acts on node `n`'s actions.
    fn act(&mut self, n: usize, acts: &mut Vec<Action>) {
        let now = self.now;
        for a in std::mem::take(acts) {
            match a {
                Action::SendProbe {
                    peer,
                    session,
                    lane,
                    via,
                    df,
                    mut probe,
                    ..
                } => {
                    let Some(s) = self.sess_of(n, session) else {
                        continue;
                    };
                    if let (Probe::Response { observed, .. }, Some(lie)) =
                        (&mut probe, self.nodes[n].lie)
                    {
                        *observed = lie(*observed, now);
                    }
                    let request = matches!(probe, Probe::Request { .. });
                    self.check_frame(n, &peer, s, &via, request, !request);
                    if request {
                        self.pa3_send(n, &peer, s, &via, "a request");
                    }
                    match probe {
                        Probe::Request { token, .. } => {
                            self.oracle.requests.insert(token, (n, peer, s, via, now));
                            if let Via::Direct { remote, .. } = via
                                && !self.oracle.rt_ips.contains(&(n, remote.ip))
                                && !self.is_roster_ip_of(n, &remote)
                            {
                                self.oracle.checked[2] += 1;
                                if probe.wire_len() != wire::PROBE_WIRE_MIN {
                                    self.oracle.fail(format!(
                                        "PA2: node {n} sent a {}-byte request to {remote:?}, never validated",
                                        probe.wire_len()
                                    ));
                                }
                                let q = self
                                    .oracle
                                    .unvalidated_requests
                                    .entry((n, remote.ip))
                                    .or_default();
                                q.push_back(now);
                                while q.front().is_some_and(|t| now.saturating_sub(*t) >= 60_000) {
                                    q.pop_front();
                                }
                                let in_window = q.len();
                                if in_window > timing::BUDGET_REQUESTS {
                                    self.oracle.fail(format!(
                                        "PA2: node {n} sent {in_window} requests in 60 s to {remote:?}, never validated"
                                    ));
                                }
                            }
                        }
                        Probe::Response { .. } => {
                            if let Via::Direct { remote, .. } = via {
                                let sent = self.oracle.responses_to.entry((n, remote)).or_default();
                                *sent += 1;
                                let sent = *sent;
                                let got = self
                                    .oracle
                                    .requests_from
                                    .get(&(n, remote))
                                    .copied()
                                    .unwrap_or(0);
                                self.oracle.checked[2] += 1;
                                if sent > got {
                                    self.oracle.fail(format!(
                                        "PA2: node {n} sent {sent} responses to {remote:?} for {got} requests"
                                    ));
                                }
                            }
                        }
                    }
                    self.emit(n, s, lane, via, df, Content::Probe(probe.to_vec()));
                }
                Action::SendControl {
                    peer,
                    session,
                    ctype,
                    body,
                } => {
                    self.nodes[n]
                        .control_queue
                        .push_back((peer, session, ctype, body));
                    if self.nodes[n].control_queue.len() > 64 {
                        self.nodes[n].control_queue.pop_front();
                    }
                }
                Action::SmallPath { addr, small, .. } => {
                    if small {
                        self.nodes[n].small.insert(addr);
                    } else {
                        self.nodes[n].small.remove(&addr);
                    }
                }
                Action::WriteHint { peer, hint } => {
                    self.oracle.checked[8] += 1;
                    let ok = self.oracle.round_trips.iter().any(|(m, p, c, v)| {
                        *m == n
                            && *p == peer
                            && c.is_none()
                            && matches!(v, Via::Direct { remote, .. } if *remote == hint.addr)
                    });
                    if !ok {
                        self.oracle.fail(format!(
                            "PA8: node {n} wrote a hint {:?} with no token round trip on a normal session",
                            hint.addr
                        ));
                    }
                    self.nodes[n].hints.insert(peer, hint);
                }
                Action::EraseHint { peer } => {
                    self.nodes[n].hints.remove(&peer);
                }
                // Measurement for the sender's pacing: nothing to send.
                Action::Delivery { .. } | Action::LaneRecord { .. } => {}
            }
        }
        // The oracle's memory of requests: a response is matched within 3 seconds.
        if self.oracle.requests.len() > 4096 {
            self.oracle
                .requests
                .retain(|_, v| now.saturating_sub(v.4) < 10_000);
            let live: BTreeSet<[u8; 8]> = self.oracle.requests.keys().copied().collect();
            self.oracle.accepted_copy.retain(|k, _| live.contains(k));
        }
    }

    /// The node an address delivers to from the public network now, if any: a routed
    /// address of its own, or a NAT's mapping to one of its inside addresses.
    fn delivers_to(&self, a: &Addr) -> Option<usize> {
        if let Some(nat) = self.nats.iter().find(|x| x.public == a.ip) {
            let e = nat.entries.iter().find(|e| e.port == a.port)?;
            return self.nodes.iter().position(|x| {
                x.locals
                    .iter()
                    .any(|(l, lan)| l.addr == e.inside.0 && *lan == e.inside.1)
            });
        }
        self.nodes.iter().position(|x| {
            x.locals
                .iter()
                .any(|(l, lan)| l.addr == *a && self.natted(*lan).is_none())
        })
    }

    fn is_roster_ip_of(&self, n: usize, a: &Addr) -> bool {
        let _ = n;
        self.nodes
            .iter()
            .filter(|x| x.hub)
            .any(|x| x.locals.iter().any(|(l, _)| l.addr.ip == a.ip))
    }

    /// PA5 and PA7 for one frame of this file that node `n` sends to `peer` on session
    /// `s` along `via`: a probe request, a probe response, or (neither) a control frame.
    fn check_frame(
        &mut self,
        n: usize,
        peer: &PeerId,
        s: usize,
        via: &Via,
        request: bool,
        response: bool,
    ) {
        // PA7: this file's frames to a hub's address only on the machine's own session
        // with that hub. A probe response goes where its request came from (PA2), so one
        // sealed under a pair's session may go to a hub's IP address (d7 §12).
        if !response
            && let Via::Direct { remote, .. } = via
            && let Some(h) = self
                .nodes
                .iter()
                .position(|x| x.hub && x.locals.iter().any(|(l, _)| l.addr == *remote))
        {
            self.oracle.checked[7] += 1;
            if self.nodes[h].id != *peer {
                self.oracle.fail(format!(
                    "PA7: node {n} sent a frame of this file to hub {h}'s address on a session with another peer"
                ));
            }
        }
        // PA5: requests of the pair table go on the current normal session: no other
        // session is used to switch.
        if request && self.sessions[s].kind.is_normal() {
            self.oracle.checked[5] += 1;
            if let Some(p) = self.node_of(peer)
                && self.normal_between(n, p) != Some(s)
            {
                self.oracle.fail(format!(
                    "PA5: node {n} sealed a pair-table request under session {s}, not the current one"
                ));
            }
        }
    }

    /// Sends what waits in node `n`'s control queue, where a path allows.
    fn flush_control(&mut self, n: usize) {
        let now = self.now;
        let items: Vec<(PeerId, u32, u8, Vec<u8>)> =
            self.nodes[n].control_queue.drain(..).collect();
        let mut keep = VecDeque::new();
        for (peer, session, ctype, body) in items {
            let Some(s) = self.sess_of(n, session) else {
                continue;
            };
            let mut sent = Vec::new();
            let mut node = std::mem::replace(&mut self.nodes[n], placeholder());
            let r = node.pm.send_control(
                &peer,
                session,
                Sending::Control,
                now,
                &mut node.rng,
                &mut sent,
            );
            self.nodes[n] = node;
            // A request the silent-path rule sent goes first, as for data (§4, d9).
            self.act(n, &mut sent);
            match r {
                Ok(route) => {
                    for send in std::iter::once(route.primary).chain(route.duplicate) {
                        self.check_pa1(n, &peer, s, &send.via, "a control frame");
                        self.pa3_send(n, &peer, s, &send.via, "a control frame");
                        if ctype != wire::CTYPE_CAND_ACK {
                            self.check_frame(n, &peer, s, &send.via, false, false);
                        }
                    }
                    // During failover the frame goes on both paths: the same bytes, one
                    // counter (§5).
                    let e = self.end_of(s, n);
                    let ctr = &mut self.sessions[s].counters[e][0];
                    let counter = *ctr;
                    *ctr += 1;
                    let sealed = Sealed {
                        sess: s,
                        from: n,
                        lane: 0,
                        counter,
                        content: Content::Control(ctype, body),
                    };
                    self.emit_sealed(n, route.primary.via, Df::Set, sealed.clone());
                    if let Some(d) = route.duplicate {
                        self.emit_sealed(n, d.via, Df::Set, sealed);
                    }
                }
                Err(_) => {
                    let mut acts = Vec::new();
                    let mut node = std::mem::replace(&mut self.nodes[n], placeholder());
                    node.pm.handle(
                        Input::ControlWaiting { peer, session },
                        now,
                        &mut node.rng,
                        &mut acts,
                    );
                    self.nodes[n] = node;
                    self.act(n, &mut acts);
                    keep.push_back((peer, session, ctype, body));
                }
            }
        }
        // What came meanwhile waits behind; at most 64 in all.
        let q = &mut self.nodes[n].control_queue;
        keep.extend(q.drain(..));
        while keep.len() > 64 {
            keep.pop_front();
        }
        *q = keep;
    }

    /// The oracle's list in force (§7.1): a `CAND` that
    /// authenticated at node `n` from node `from` on session `s` is accepted only if, on a
    /// limited session, `n` is a hub and the list has at most 4 records, all on lane 0;
    /// its session is the newest of its class `n` has with the peer (the harness's order);
    /// and its `gen` is above the last accepted on that same session (the first on a
    /// newer session whatever its `gen`). The list it replaces is kept with the time.
    fn accept_list(&mut self, n: usize, from: usize, s: usize, c: &wire::Cand) {
        let normal = self.sessions[s].kind.is_normal();
        if !normal
            && (!self.nodes[n].hub
                || c.records.len() > wire::CAND_MAX_LIMITED
                || c.records.iter().any(|r| r.lane != 0))
        {
            return;
        }
        if normal && self.normal_between(n, from) != Some(s) {
            return;
        }
        let class = if normal { None } else { Some(s) };
        let peer = self.nodes[from].id;
        let now = self.now;
        let records: BTreeSet<Record> = c.records.iter().copied().collect();
        match self.oracle.lists.get_mut(&(n, peer, class)) {
            None => {
                self.oracle.lists.insert(
                    (n, peer, class),
                    Lists {
                        sess: s,
                        generation: c.generation,
                        records,
                        older: Vec::new(),
                        first_at: now,
                    },
                );
            }
            Some(l) => {
                if l.sess == s && c.generation <= l.generation {
                    return;
                }
                let old = std::mem::replace(&mut l.records, records);
                l.older.push((old, now));
                l.older
                    .retain(|(_, at)| now.saturating_sub(*at) <= REPLACED_MS + 1_000);
                l.sess = s;
                l.generation = c.generation;
            }
        }
    }

    /// PA3 for a path of a candidate (or, once a list came in its table, of the RESP
    /// address, §1 cause 3) of node `n` to `peer` in `class`, in `state`, to `remote` on
    /// `lane`: it may exist if its record is listed now (in
    /// the accepted list, or one replaced less than 5 s ago, plus one step of the clock);
    /// else only kept: not Probing, and something authenticated from there in the last
    /// 30 s (plus one step). `None` if it may; the failure if not.
    #[allow(clippy::too_many_arguments)]
    fn pa3_listed(
        &mut self,
        n: usize,
        peer: PeerId,
        class: Option<usize>,
        lane: u8,
        remote: Addr,
        state: State,
        resp: bool,
    ) -> Option<String> {
        let now = self.now;
        let step = self.latency;
        let l = self.oracle.lists.get(&(n, peer, class));
        if resp {
            // A RESP address's path is a candidate's once a list came in its table, and
            // only after the 5 s that list may wait.
            match l {
                Some(l) if now > l.first_at + REPLACED_MS + step => {}
                _ => return None,
            }
        }
        let names = |r: &BTreeSet<Record>| r.iter().any(|x| x.addr == remote && x.lane == lane);
        let in_force = l.is_some_and(|l| names(&l.records));
        if in_force {
            return None;
        }
        self.oracle.withdrawn_judged += 1;
        let recent = l.is_some_and(|l| {
            l.older
                .iter()
                .any(|(r, at)| now.saturating_sub(*at) <= REPLACED_MS + step && names(r))
        });
        if recent {
            return None;
        }
        let heard = self
            .oracle
            .heard
            .get(&(n, peer, class, lane, remote))
            .is_some_and(|t| now.saturating_sub(*t) <= KEPT_MS + step);
        if state != State::Probing && heard {
            self.oracle.kept_judged += 1;
            return None;
        }
        Some(format!(
            "PA3: a path to an address the list in force no longer names: node {n}, {remote:?} lane {lane}, {state:?}{}",
            if heard {
                ""
            } else {
                ", nothing heard from it in 30 s"
            }
        ))
    }

    /// PA3 for a send (a request, an IP packet or a control frame) by node `n` to `peer`
    /// on path `via` of the table of session `s`.
    fn pa3_send(&mut self, n: usize, peer: &PeerId, s: usize, via: &Via, what: &str) {
        let Via::Direct { remote, .. } = *via else {
            return;
        };
        let class = if self.sessions[s].kind.is_normal() {
            None
        } else {
            Some(s)
        };
        let table = match class {
            None => Table::Pair,
            Some(_) => Table::Limited(self.sessions[s].idx[self.end_of(s, n)]),
        };
        let Some(v) = self.nodes[n]
            .pm
            .paths(peer, self.now)
            .into_iter()
            .find(|v| v.table == table && v.via == *via)
        else {
            return;
        };
        let resp = match v.cause {
            Cause::Candidate(_) => false,
            Cause::Resp => true,
            _ => return,
        };
        if let Some(f) = self.pa3_listed(n, *peer, class, v.lane, remote, v.state, resp) {
            self.oracle.fail(format!("{f} (sent {what})"));
        }
    }

    /// PA1: nothing but probes on a direct path that has not had a token round trip.
    fn check_pa1(&mut self, n: usize, peer: &PeerId, s: usize, via: &Via, what: &str) {
        let Via::Direct { remote, .. } = via else {
            return;
        };
        let class = if self.sessions[s].kind.is_normal() {
            None
        } else {
            Some(s)
        };
        self.oracle.checked[1] += 1;
        if !self.oracle.round_trips.contains(&(n, *peer, class, *via)) {
            self.oracle.fail(format!(
                "PA1: node {n} sent {what} to {remote:?} with no token round trip on that path"
            ));
        }
        // §13: nobody but a party on the way can make a machine send its traffic to an
        // address of that party's choosing. So the round trip must have crossed the path
        // itself, except where §2 and §13 state otherwise: a hub's response while the
        // machine has no hub-reported address is taken on the hub's word, which only
        // ever validates a path to that hub's own roster address.
        let to_hub = self
            .nodes
            .iter()
            .any(|x| x.hub && x.id == *peer && x.locals.iter().any(|(l, _)| l.addr == *remote));
        // Nor is an address that delivers to the sender itself (one of its own, or a NAT
        // mapping of its own), or any port of its own NAT's public IP: whoever gets that
        // traffic shares the sender's public address, which §13 states as a limit.
        let lans: Vec<u32> = self.nodes[n].locals.iter().map(|(_, lan)| *lan).collect();
        let own_nat = self
            .nats
            .iter()
            .any(|x| x.public == remote.ip && lans.iter().any(|l| x.lans.contains(l)));
        let to_self = own_nat || self.delivers_to(remote) == Some(n);
        self.oracle.checked[9] += 1;
        if !to_hub && !to_self && !self.oracle.real_trips.contains(&(n, *peer, class, *via)) {
            self.oracle.fail(format!(
                "S13: node {n} sent {what} to {remote:?}: its request reached the peer only through someone else"
            ));
        }
    }

    /// Node `a` sends an IP packet of `len` bytes to peer node `b` on `lane`. Returns
    /// whether it went.
    pub fn send_ip(&mut self, a: usize, b: usize, lane: u8, len: usize) -> bool {
        let Some(s) = self.normal_between(a, b) else {
            return false;
        };
        let peer = self.nodes[b].id;
        let now = self.now;
        let wire_len = 32 + len.next_multiple_of(16);
        let mut acts = Vec::new();
        let mut node = std::mem::replace(&mut self.nodes[a], placeholder());
        let r = node
            .pm
            .send_data(&peer, lane, wire_len, now, &mut node.rng, &mut acts);
        let views = node.pm.paths(&peer, now);
        self.nodes[a] = node;
        self.act(a, &mut acts);
        self.flush_control(a);
        let Ok(route) = r else {
            return false;
        };
        // PA3: the path sent on is Validated (or a Suspect one that was).
        self.oracle.checked[3] += 1;
        for (send, dup) in
            std::iter::once((route.primary, false)).chain(route.duplicate.map(|d| (d, true)))
        {
            let st = views.iter().find(|v| v.id == send.path).map(|v| v.state);
            let ok = if dup {
                st == Some(State::Validated)
            } else {
                matches!(st, Some(State::Validated | State::Suspect))
            };
            if !ok {
                self.oracle
                    .fail(format!("PA3: node {a} sent data on a path in {st:?}"));
            }
            self.check_pa1(a, &peer, s, &send.via, "an IP packet");
            self.pa3_send(a, &peer, s, &send.via, "an IP packet");
        }
        // The same bytes on both: one counter.
        let e = self.end_of(s, a);
        let ctr = &mut self.sessions[s].counters[e][usize::from(lane.min(7))];
        let counter = *ctr;
        *ctr += 1;
        let sealed = Sealed {
            sess: s,
            from: a,
            lane,
            counter,
            content: Content::Ip(len),
        };
        let df = route.primary.df(wire_len);
        self.emit_sealed(a, route.primary.via, df, sealed.clone());
        if let Some(d) = route.duplicate {
            self.emit_sealed(a, d.via, d.df(wire_len), sealed);
        }
        true
    }

    fn tick_node(&mut self, n: usize) {
        let now = self.now;
        let mut acts = std::mem::take(&mut self.actions);
        acts.clear();
        let mut node = std::mem::replace(&mut self.nodes[n], placeholder());
        node.pm.tick(now, &mut node.rng, &mut acts);
        self.nodes[n] = node;
        self.act(n, &mut acts);
        self.actions = acts;
        self.flush_control(n);
    }

    /// Runs the world until `until`: datagrams arrive and every timer runs on time.
    pub fn run_until(&mut self, until: u64) {
        // What a test put in a control queue by hand goes (or waits) now.
        for n in 0..self.nodes.len() {
            self.flush_control(n);
        }
        let mut guard = 0u32;
        loop {
            guard += 1;
            assert!(guard < 2_000_000, "the world did not settle");
            let next_net = self.net.iter().map(|(t, _)| *t).min();
            let next_timer = (0..self.nodes.len())
                .filter_map(|n| self.nodes[n].pm.next_deadline(self.now))
                .min();
            let next = match (next_net, next_timer) {
                (Some(a), Some(b)) => a.min(b),
                (a, b) => match a.or(b) {
                    Some(t) => t,
                    None => break,
                },
            };
            if next > until {
                break;
            }
            self.now = self.now.max(next);
            // Datagrams due now, in the order they were sent.
            let mut due: Vec<(u64, Datagram)> = Vec::new();
            let mut rest = Vec::new();
            for x in self.net.drain(..) {
                if x.0 <= self.now {
                    due.push(x);
                } else {
                    rest.push(x);
                }
            }
            self.net = rest;
            due.sort_by_key(|(t, d)| (*t, d.uid));
            for (_, d) in due {
                self.deliver(d);
            }
            for n in 0..self.nodes.len() {
                let mut spins = 0;
                while self.nodes[n]
                    .pm
                    .next_deadline(self.now)
                    .is_some_and(|t| t <= self.now)
                {
                    spins += 1;
                    assert!(
                        spins < 8,
                        "node {n}: a deadline at {} that tick does not act on",
                        self.now
                    );
                    self.tick_node(n);
                }
                self.flush_control(n);
            }
            self.check_state();
        }
        self.now = self.now.max(until);
    }

    /// PA3, PA4 and PA6 over every node's tables, and the limit of 4 direct paths in a
    /// limited table (d11, §1).
    pub fn check_state(&mut self) {
        let mut fails = Vec::new();
        for n in 0..self.nodes.len() {
            for peer in self.nodes[n].pm.peer_ids() {
                let pn = self.node_of(&peer);
                let views = self.nodes[n].pm.paths(&peer, self.now);
                let mut direct_in: BTreeMap<u32, usize> = BTreeMap::new();
                for v in &views {
                    let class = match v.table {
                        Table::Pair => None,
                        Table::Limited(idx) => self.sess_of(n, idx),
                    };
                    if let (Table::Limited(idx), Via::Direct { .. }) = (v.table, v.via) {
                        *direct_in.entry(idx).or_default() += 1;
                    }
                    // PA3: a path exists only for an address in the list in force, a
                    // granted relayed path, the initiator's RESP address, or a hub's roster
                    // address; one whose record has left the list is kept only while it is
                    // Validated or Suspect and heard from in the last 30 s (§7.1).
                    let ok = match (v.cause, v.via) {
                        (Cause::Candidate(r), Via::Direct { remote, .. }) => {
                            match self.pa3_listed(n, peer, class, r.lane, remote, v.state, false) {
                                None => true,
                                Some(f) => {
                                    fails.push(f);
                                    true
                                }
                            }
                        }
                        (Cause::Roster, Via::Direct { remote, .. }) => pn.is_some_and(|p| {
                            self.nodes[p].hub
                                && self.nodes[p].locals.iter().any(|(l, _)| l.addr == remote)
                        }),
                        // An address a hub's request came from (§1 cause 4): made only in
                        // the pair table of a hub, and validated only by a round trip
                        // (PA4); where it may point is §3's budget's business.
                        (Cause::HubAddress, Via::Direct { .. }) => {
                            v.table == Table::Pair && pn.is_some_and(|p| self.nodes[p].hub)
                        }
                        (Cause::Resp, Via::Direct { local, remote }) => {
                            if let Some(f) =
                                self.pa3_listed(n, peer, class, v.lane, remote, v.state, true)
                            {
                                fails.push(f);
                            }
                            self.oracle.resp_addrs.contains(&(n, peer, local, remote))
                        }
                        (Cause::Relay, Via::Relayed(id)) => self
                            .relays
                            .iter()
                            .any(|r| r.up && r.ids.contains(&id) && r.ends.contains(&n)),
                        _ => false,
                    };
                    if !ok {
                        fails.push(format!(
                            "PA3: node {n} has a path {:?} {:?} nobody made",
                            v.cause, v.via
                        ));
                    }
                    // PA4: Validated in the pair table only by a round trip under a normal
                    // session.
                    if v.table == Table::Pair && v.state != State::Probing {
                        let ok = self.oracle.round_trips.contains(&(n, peer, None, v.via));
                        if !ok {
                            fails.push(format!(
                                "PA4: node {n}'s pair path {:?} is {:?} with no round trip under a normal session",
                                v.via, v.state
                            ));
                        }
                    }
                    if v.table != Table::Pair && v.state != State::Probing {
                        let ok = self.oracle.round_trips.contains(&(n, peer, class, v.via));
                        if !ok {
                            fails.push(format!(
                                "PA4: node {n}'s limited path {:?} is {:?} with no round trip under its session",
                                v.via, v.state
                            ));
                        }
                    }
                }
                // The limit of 4 (d11, §1): a limited table holds at most 4 direct paths; a
                // granted relayed path is not counted. A trace can't judge this when kept
                // paths and a new list together pass it; the tables can.
                for (idx, count) in direct_in {
                    if count >= LIMITED_MAX {
                        self.oracle.limit_judged += 1;
                    }
                    if count > LIMITED_MAX {
                        fails.push(format!(
                            "LIMIT4: node {n}'s limited table {idx:#x} holds {count} direct paths"
                        ));
                    }
                }
                // PA6: a list comes from the peer, inside a session of the table's class:
                // the manager's list in force is one the oracle accepted (or one it
                // replaced in the last 5 s, which the manager may still act on).
                if let Some(l) = self.nodes[n].pm.list_in_force(&peer, Table::Pair) {
                    let now = self.now;
                    let step = self.latency;
                    let lists = self.oracle.lists.get(&(n, peer, None));
                    let taken = l.iter().all(|r| {
                        lists.is_some_and(|x| {
                            x.records.contains(r)
                                || x.older.iter().any(|(o, at)| {
                                    now.saturating_sub(*at) <= REPLACED_MS + step && o.contains(r)
                                })
                        })
                    });
                    if !taken {
                        fails.push(format!("PA6: node {n}'s pair list for a peer holds records of no list it accepted on a normal session"));
                    }
                }
            }
        }
        self.oracle.checked[6] += 1;
        for f in fails {
            self.oracle.fail(f);
        }
    }

    /// The handshake as the path rules see it (§9): the initiator asks where to send its
    /// INIT; if anywhere, a session is made, and a RESP from a direct target makes a path.
    /// Returns the session, or `None` if no handshake could be attempted.
    pub fn handshake(&mut self, a: usize, b: usize, kind: SessionKind, lanes: u8) -> Option<usize> {
        let peer = self.nodes[b].id;
        let now = self.now;
        let t = self.nodes[a].pm.init_targets(&peer, now);
        if t.relayed.is_none() && t.direct.is_empty() {
            return None;
        }
        // The RESP comes back from the first direct target that is really the peer's.
        let resp = t
            .direct
            .iter()
            .copied()
            .find(|(_, addr)| self.nodes[b].locals.iter().any(|(l, _)| l.addr == *addr));
        let relayed_ok = t.relayed.is_some() && self.hubs_up;
        if resp.is_none() && !relayed_ok {
            return None;
        }
        let s = self.session(a, b, kind, lanes);
        if let Some((local, from)) = resp {
            self.oracle.resp_addrs.insert((a, peer, local, from));
            let session = self.sessions[s].idx[0];
            self.feed(
                a,
                Input::RespFrom {
                    peer,
                    session,
                    local,
                    from,
                },
            );
        }
        Some(s)
    }

    /// The first violation, if any.
    pub fn violation(&self) -> Option<&str> {
        self.oracle.violation.as_deref()
    }

    /// What reached an IP no node owns.
    pub fn stray_to(&self, ip: &[u8; 16]) -> &[(u64, usize, bool)] {
        self.stray.get(ip).map_or(&[], |v| v.as_slice())
    }
}

impl Default for World {
    fn default() -> Self {
        World::new()
    }
}

fn placeholder() -> Node {
    Node {
        id: [0; 16],
        hub: false,
        pm: PathManager::new(Config::default()),
        locals: Vec::new(),
        rng: Rng(0),
        hints: BTreeMap::new(),
        small: BTreeSet::new(),
        control_queue: VecDeque::new(),
        lie: None,
        ip_in: BTreeMap::new(),
    }
}

/// An IPv4 test address in 198.18.0.0/15.
pub fn a4(c: u8, d: u8, port: u16) -> Addr {
    Addr::v4([198, 18, c, d], port)
}

/// An IPv4 test address in 198.19.0.0/16 (a second public range).
pub fn b4(c: u8, d: u8, port: u16) -> Addr {
    Addr::v4([198, 19, c, d], port)
}
