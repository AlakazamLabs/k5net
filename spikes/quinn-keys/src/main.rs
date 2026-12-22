//! Phase-0 spike: can quinn-proto run with packet keys supplied
//! from outside (K5P), with no TLS and no sockets, and can a K5P re-handshake
//! be presented to it as a QUIC key update?
//!
//! Two quinn-proto endpoints talk through an in-memory link on a virtual
//! clock. The client opens one bidirectional stream and sends 1 MiB; the
//! server echoes it back. Both directions are checked byte for byte. Every
//! failed check exits non-zero.

mod provider;

use std::collections::BTreeMap;
use std::net::{Ipv6Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::{
    ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    Event, RandomConnectionIdGenerator, ReadError, ServerConfig, StreamId, TransportConfig,
    WriteError,
};
use ring::aead;

use provider::{ExtClientConfig, ExtServerConfig, KeySource, Protection, ResetKey, TokenKey};

const PAYLOAD: usize = 1 << 20;
/// The application writes this much per pacing tick, so the transfer lasts
/// long enough (in virtual time) to see many re-handshakes.
const PACE_CHUNK: usize = 4096;
const PACE_TICK: Duration = Duration::from_millis(10);
/// Stand-in for K5P's 120 s REKEY_AFTER, scaled down to the virtual transfer.
const REKEY_EVERY: Duration = Duration::from_millis(200);
const MIN_REKEYS: u64 = 8;
/// K5P carries 1400 bytes of UDP payload; its transport packet costs 16 bytes
/// of header and 16 of tag, and pads to 16. 1360 is the largest QUIC datagram
/// that fits with no padding.
const QUIC_MTU: u16 = 1360;
const K5P_PATH_PAYLOAD: usize = 1400;
const VIRTUAL_LIMIT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
struct Scenario {
    name: &'static str,
    protection: Protection,
    cid_len: usize,
    /// Wrap every QUIC datagram in a K5P-like transport packet whose key is
    /// replaced at every re-handshake; QUIC itself never sees the re-handshake.
    outer_k5p: bool,
    one_way: Duration,
    loss_per_mille: u32,
    reorder_per_mille: u32,
    /// Aead only: the initiator flips its QUIC key phase before the peer has
    /// the new key (it gets it `2 * one_way` later). Packets in between fail
    /// to open and must be recovered by retransmission.
    flip_before_peer_has_key: bool,
    seed: u64,
}

const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "A1 external AEAD keys, key update per re-handshake",
        protection: Protection::Aead,
        cid_len: 8,
        outer_k5p: false,
        one_way: Duration::from_millis(5),
        loss_per_mille: 0,
        reorder_per_mille: 0,
        flip_before_peer_has_key: false,
        seed: 1,
    },
    Scenario {
        name: "A2 as A1, 2% loss, 2% reordering, peer gets each key late",
        protection: Protection::Aead,
        cid_len: 8,
        outer_k5p: false,
        one_way: Duration::from_millis(5),
        loss_per_mille: 20,
        reorder_per_mille: 20,
        flip_before_peer_has_key: true,
        seed: 2,
    },
    Scenario {
        name: "B1 null QUIC crypto inside a K5P-like seal, zero-length CIDs",
        protection: Protection::Null,
        cid_len: 0,
        outer_k5p: true,
        one_way: Duration::from_millis(5),
        loss_per_mille: 0,
        reorder_per_mille: 0,
        flip_before_peer_has_key: false,
        seed: 3,
    },
    Scenario {
        name: "B2 as B1, 2% loss, 2% reordering",
        protection: Protection::Null,
        cid_len: 0,
        outer_k5p: true,
        one_way: Duration::from_millis(5),
        loss_per_mille: 20,
        reorder_per_mille: 20,
        flip_before_peer_has_key: false,
        seed: 4,
    },
];

// ---------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*: test traffic only, never key material for anything real.
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for c in out.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
    fn per_mille(&mut self, p: u32) -> bool {
        (self.next() % 1000) < p as u64
    }
}

/// A K5P-like transport packet (spec/k5p-v1.md §6): 16-byte header
/// (type, flags = class 1 "stream", lane, phase, receiver index, counter),
/// then the QUIC datagram zero-padded to a multiple of 16, then a 16-byte tag.
/// The receiver gets the padded plaintext: K5P has no inner length field.
struct K5pSim {
    /// session id -> (client-to-server key, server-to-client key)
    sessions: BTreeMap<u32, (aead::LessSafeKey, aead::LessSafeKey)>,
    current: u32,
    counters: [u64; 2],
    rx_sessions: BTreeMap<u32, u64>,
    rx_stale: u64,
    rehandshakes: u64,
    pad_bytes: u64,
    packets: u64,
    max_outer: usize,
}

fn chacha(k: &[u8; 32]) -> aead::LessSafeKey {
    aead::LessSafeKey::new(aead::UnboundKey::new(&aead::CHACHA20_POLY1305, k).expect("key"))
}

impl K5pSim {
    fn new(secret: [u8; 32]) -> Self {
        let mut s = Self {
            sessions: BTreeMap::new(),
            current: 0,
            counters: [0; 2],
            rx_sessions: BTreeMap::new(),
            rx_stale: 0,
            rehandshakes: 0,
            pad_bytes: 0,
            packets: 0,
            max_outer: 0,
        };
        s.install(0, secret);
        s
    }

    fn install(&mut self, id: u32, secret: [u8; 32]) {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        provider::expand(&secret, b"k5p c2s", &[], &mut a);
        provider::expand(&secret, b"k5p s2c", &[], &mut b);
        self.sessions.insert(id, (chacha(&a), chacha(&b)));
    }

    /// A new session replaces the current one at once on both ends; the
    /// previous one is kept for packets in flight (K5P's KEEP_PREVIOUS).
    fn rehandshake(&mut self, secret: [u8; 32]) {
        self.current += 1;
        self.install(self.current, secret);
        let keep = self.current - 1;
        self.sessions.retain(|&id, _| id >= keep);
        self.rehandshakes += 1;
    }

    fn key(&self, id: u32, dir: usize) -> Option<&aead::LessSafeKey> {
        self.sessions
            .get(&id)
            .map(|(a, b)| if dir == 0 { a } else { b })
    }

    fn seal(&mut self, dir: usize, dgram: &[u8]) -> Vec<u8> {
        self.counters[dir] += 1;
        let ctr = self.counters[dir];
        let mut hdr = [0u8; 16];
        hdr[0] = 0x06;
        hdr[1] = 0x01; // class 1: stream
        hdr[3] = self.current as u8;
        hdr[4..8].copy_from_slice(&self.current.to_be_bytes());
        hdr[8..16].copy_from_slice(&ctr.to_be_bytes());
        let mut body = dgram.to_vec();
        let pad = (16 - body.len() % 16) % 16;
        body.resize(body.len() + pad, 0);
        self.pad_bytes += pad as u64;
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&ctr.to_be_bytes());
        self.key(self.current, dir)
            .expect("current session")
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(n),
                aead::Aad::from(hdr),
                &mut body,
            )
            .expect("seal");
        let mut out = hdr.to_vec();
        out.extend_from_slice(&body);
        self.packets += 1;
        self.max_outer = self.max_outer.max(out.len());
        out
    }

    fn open(&mut self, dir: usize, pkt: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let id = u32::from_be_bytes(pkt[4..8].try_into().unwrap());
        let Some(key) = self.key(id, dir) else {
            self.rx_stale += 1;
            return Ok(None);
        };
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&pkt[8..16]);
        let mut body = pkt[16..].to_vec();
        let plain = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(n),
                aead::Aad::from(&pkt[..16]),
                &mut body,
            )
            .map_err(|_| format!("outer K5P packet failed to open (session {id})"))?
            .len();
        body.truncate(plain);
        *self.rx_sessions.entry(id).or_default() += 1;
        Ok(Some(body))
    }
}

// ---------------------------------------------------------------------------

struct Peer {
    endpoint: Endpoint,
    conn: Option<(ConnectionHandle, Connection)>,
    addr: SocketAddr,
    /// (arrival time, sequence) -> datagram as it travels on the link
    inbound: BTreeMap<(Instant, u64), Vec<u8>>,
    keys: Arc<KeySource>,
    connected: bool,
}

struct Pending {
    initiator: usize,
    peer_install_at: Instant,
    flipped: bool,
    generation: u64,
}

#[derive(Default)]
struct Outcome {
    lines: Vec<String>,
}
impl Outcome {
    fn line(&mut self, s: String) {
        self.lines.push(s);
    }
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.initial_mtu(QUIC_MTU);
    t.min_mtu(QUIC_MTU);
    t.mtu_discovery_config(None); // K5P owns path MTU
    Arc::new(t)
}

fn endpoint_config(cid_len: usize, seed: [u8; 32]) -> EndpointConfig {
    let mut c = EndpointConfig::new(Arc::new(ResetKey::new(&seed)));
    c.cid_generator(move || Box::new(RandomConnectionIdGenerator::new(cid_len)));
    c.rng_seed(Some(seed));
    c
}

fn run(sc: &Scenario) -> Result<Outcome, String> {
    let mut out = Outcome::default();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ sc.seed);
    let t0 = Instant::now();
    let mut now = t0;

    // What K5P's exporter would give both ends: a pre-shared secret for the
    // QUIC handshake spaces and the first two 1-RTT generations (quinn-proto
    // holds generation 1 in reserve from the moment the handshake completes).
    let psk = rng.bytes32();
    let ks = [
        KeySource::new(sc.protection, psk),
        KeySource::new(sc.protection, psk),
    ];
    for g in 0..2 {
        let s = rng.bytes32();
        for k in &ks {
            k.install(g, s);
        }
    }

    let addrs: [SocketAddr; 2] = [
        (Ipv6Addr::LOCALHOST, 1001).into(), // placeholder addresses: nothing is bound
        (Ipv6Addr::LOCALHOST, 1002).into(),
    ];
    let mut scfg = ServerConfig::new(
        Arc::new(ExtServerConfig { src: ks[1].clone() }),
        Arc::new(TokenKey::new(&rng.bytes32())),
    );
    scfg.transport_config(transport());
    scfg.migration(false);
    let mut peers = [
        Peer {
            endpoint: Endpoint::new(
                Arc::new(endpoint_config(sc.cid_len, rng.bytes32())),
                None,
                false,
                None,
            ),
            conn: None,
            addr: addrs[0],
            inbound: BTreeMap::new(),
            keys: ks[0].clone(),
            connected: false,
        },
        Peer {
            endpoint: Endpoint::new(
                Arc::new(endpoint_config(sc.cid_len, rng.bytes32())),
                Some(Arc::new(scfg)),
                false,
                None,
            ),
            conn: None,
            addr: addrs[1],
            inbound: BTreeMap::new(),
            keys: ks[1].clone(),
            connected: false,
        },
    ];
    let mut ccfg = ClientConfig::new(Arc::new(ExtClientConfig { src: ks[0].clone() }));
    ccfg.transport_config(transport());
    let conn = peers[0]
        .endpoint
        .connect(now, ccfg, addrs[1], "peer.k5net")
        .map_err(|e| format!("connect: {e}"))?;
    peers[0].conn = Some(conn);

    let mut k5p = sc.outer_k5p.then(|| K5pSim::new(rng.bytes32()));

    let payload: Vec<u8> = (0..PAYLOAD).map(|_| rng.next() as u8).collect();
    let mut seq = 0u64;
    let mut buf = Vec::with_capacity(2048);

    // Application state.
    let mut c_sid: Option<StreamId> = None;
    let mut c_sent = 0usize;
    let mut c_finished = false;
    let mut c_rx: Vec<u8> = Vec::with_capacity(PAYLOAD);
    let mut c_fin = false;
    let mut s_sid: Option<StreamId> = None;
    let mut s_rx: Vec<u8> = Vec::with_capacity(PAYLOAD);
    let mut s_fin = false;
    let mut s_echoed = 0usize;
    let mut s_finished = false;
    let mut connected_at: Option<Instant> = None;

    // Re-handshake state.
    let mut next_rekey: Option<Instant> = None;
    let mut pending: Option<Pending> = None;
    let mut rekeys_done = 0u64;
    let mut fresh_generations = 0u64;
    let mut next_initiator = 0usize;
    let mut dropped = 0u64;
    let mut reordered = 0u64;
    let mut max_dgram = 0usize;
    let mut handshake_dgrams = [0u64; 2];

    let mut iters = 0u64;
    loop {
        iters += 1;
        if now - t0 > VIRTUAL_LIMIT {
            return Err(format!(
                "no completion within {VIRTUAL_LIMIT:?} of virtual time (client sent {c_sent}, server got {}, client got {})",
                s_rx.len(),
                c_rx.len()
            ));
        }
        if iters > 20_000_000 {
            return Err("iteration limit".into());
        }
        let mut progressed = false;

        // 1. Deliver datagrams that have arrived.
        for i in 0..2 {
            loop {
                let Some((&(at, _), _)) = peers[i].inbound.first_key_value() else {
                    break;
                };
                if at > now {
                    break;
                }
                let (_, wire) = peers[i].inbound.pop_first().unwrap();
                progressed = true;
                let dgram = match k5p.as_mut() {
                    // dir: what the sender used; client (0) sends c2s (0)
                    Some(k) => match k.open(1 - i, &wire)? {
                        Some(d) => d,
                        None => continue,
                    },
                    None => wire,
                };
                let from = peers[1 - i].addr;
                buf.clear();
                let ev = peers[i].endpoint.handle(
                    now,
                    from,
                    None,
                    None,
                    BytesMut::from(&dgram[..]),
                    &mut buf,
                );
                match ev {
                    None => {}
                    Some(DatagramEvent::ConnectionEvent(ch, cev)) => {
                        let (h, c) = peers[i]
                            .conn
                            .as_mut()
                            .ok_or("event for unknown connection")?;
                        if *h != ch {
                            return Err("event for another connection".into());
                        }
                        c.handle_event(cev);
                    }
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        if i != 1 || peers[1].conn.is_some() {
                            return Err("unexpected new connection".into());
                        }
                        let mut rbuf = Vec::new();
                        match peers[1].endpoint.accept(incoming, now, &mut rbuf, None) {
                            Ok(conn) => peers[1].conn = Some(conn),
                            Err(e) => return Err(format!("accept: {}", e.cause)),
                        }
                    }
                    Some(DatagramEvent::Response(t)) => {
                        return Err(format!(
                            "endpoint answered statelessly ({} bytes): unexpected",
                            t.size
                        ));
                    }
                }
            }
        }

        // 2. Timers.
        for p in peers.iter_mut() {
            if let Some((_, c)) = p.conn.as_mut() {
                if c.poll_timeout().is_some_and(|t| t <= now) {
                    c.handle_timeout(now);
                    progressed = true;
                }
            }
        }

        // 3. Connection events.
        for (i, p) in peers.iter_mut().enumerate() {
            if let Some((_, c)) = p.conn.as_mut() {
                while let Some(ev) = c.poll() {
                    match ev {
                        Event::Connected => {
                            p.connected = true;
                            if i == 0 {
                                connected_at = Some(now);
                                next_rekey = Some(now + REKEY_EVERY);
                            }
                        }
                        Event::ConnectionLost { reason } => {
                            return Err(format!(
                                "{} lost the connection: {reason}",
                                ["client", "server"][i]
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }

        // 4. Application: client writes (paced) and reads the echo; server echoes.
        if let (true, Some((_, c))) = (peers[0].connected, peers[0].conn.as_mut()) {
            if c_sid.is_none() {
                c_sid = Some(c.streams().open(Dir::Bi).ok_or("could not open a stream")?);
            }
            let sid = c_sid.unwrap();
            let ticks =
                ((now - connected_at.unwrap()).as_millis() / PACE_TICK.as_millis()) as usize + 1;
            let allowed = (ticks * PACE_CHUNK).min(PAYLOAD);
            while c_sent < allowed {
                match c.send_stream(sid).write(&payload[c_sent..allowed]) {
                    Ok(n) => {
                        c_sent += n;
                        progressed = true;
                    }
                    Err(WriteError::Blocked) => break,
                    Err(e) => return Err(format!("client write: {e}")),
                }
            }
            if c_sent == PAYLOAD && !c_finished {
                c.send_stream(sid)
                    .finish()
                    .map_err(|e| format!("client finish: {e}"))?;
                c_finished = true;
                progressed = true;
            }
            if !c_fin {
                let got = read_all(c, sid, &mut c_rx, &mut c_fin)?;
                progressed |= got;
            }
        }
        if let (true, Some((_, c))) = (peers[1].connected, peers[1].conn.as_mut()) {
            if s_sid.is_none() {
                s_sid = c.streams().accept(Dir::Bi);
            }
            if let Some(sid) = s_sid {
                if !s_fin {
                    progressed |= read_all(c, sid, &mut s_rx, &mut s_fin)?;
                }
                while s_echoed < s_rx.len() {
                    match c.send_stream(sid).write(&s_rx[s_echoed..]) {
                        Ok(n) => {
                            s_echoed += n;
                            progressed = true;
                        }
                        Err(WriteError::Blocked) => break,
                        Err(e) => return Err(format!("server write: {e}")),
                    }
                }
                if s_fin && s_echoed == s_rx.len() && !s_finished {
                    c.send_stream(sid)
                        .finish()
                        .map_err(|e| format!("server finish: {e}"))?;
                    s_finished = true;
                    progressed = true;
                }
            }
        }

        // 5. Re-handshakes.
        let transfer_running = !c_fin;
        if transfer_running && pending.is_none() && next_rekey.is_some_and(|t| t <= now) {
            let secret = rng.bytes32();
            if let Some(k) = k5p.as_mut() {
                // Outer seal only: QUIC is not told anything.
                k.rehandshake(secret);
                rekeys_done += 1;
                next_rekey = Some(now + REKEY_EVERY);
            } else {
                // The generation quinn-proto holds as "next" on the initiator.
                let ini = next_initiator;
                let g = peers[ini].keys.stats.next_key_calls.load(Relaxed);
                // Generation 1 was supplied with generation 0; if quinn-proto
                // has not used it up by its own early update, this re-handshake
                // moves onto it and the fresh secret waits for the next one.
                let secret = peers[ini].keys.secret(g).unwrap_or(secret);
                if peers[ini].keys.install(g, secret) {
                    fresh_generations += 1;
                }
                let lag = if sc.flip_before_peer_has_key {
                    sc.one_way * 2
                } else {
                    Duration::ZERO
                };
                if lag.is_zero() {
                    peers[1 - ini].keys.install(g, secret);
                }
                pending = Some(Pending {
                    initiator: ini,
                    peer_install_at: now + lag,
                    flipped: false,
                    generation: g,
                });
                stash_secret(g, secret);
            }
            progressed = true;
        }
        if let Some(p) = pending.as_mut() {
            let ini = p.initiator;
            if !peers[1 - ini].keys.is_installed(p.generation) && now >= p.peer_install_at {
                peers[1 - ini]
                    .keys
                    .install(p.generation, take_secret(p.generation));
                progressed = true;
            }
            let peer_ready = peers[1 - ini].keys.is_installed(p.generation);
            if !p.flipped && (peer_ready || sc.flip_before_peer_has_key) {
                let before = peers[ini].keys.stats.next_key_calls.load(Relaxed);
                let (_, c) = peers[ini].conn.as_mut().unwrap();
                c.force_key_update();
                // force_key_update returns nothing and silently ignores the call
                // while the previous update's old keys are still kept
                // (connection/mod.rs:1314); the provider's counter is the only
                // way to know whether it took.
                if peers[ini].keys.stats.next_key_calls.load(Relaxed) > before {
                    p.flipped = true;
                    progressed = true;
                }
            }
            if p.flipped && peer_ready {
                pending = None;
                rekeys_done += 1;
                next_initiator = 1 - next_initiator;
                next_rekey = Some(now + REKEY_EVERY);
            }
        }

        // 6. Transmit, and endpoint bookkeeping.
        for i in 0..2 {
            let (left, right) = peers.split_at_mut(1);
            let (me, other) = if i == 0 {
                (&mut left[0], &mut right[0])
            } else {
                (&mut right[0], &mut left[0])
            };
            let Some((ch, c)) = me.conn.as_mut() else {
                continue;
            };
            loop {
                let mut more = false;
                while let Some(ev) = c.poll_endpoint_events() {
                    if let Some(cev) = me.endpoint.handle_event(*ch, ev) {
                        c.handle_event(cev);
                    }
                    more = true;
                }
                buf.clear();
                if let Some(t) = c.poll_transmit(now, 1, &mut buf) {
                    more = true;
                    progressed = true;
                    let d = &buf[..t.size];
                    max_dgram = max_dgram.max(d.len());
                    if !me.connected {
                        handshake_dgrams[i] += 1;
                    }
                    let wire = match k5p.as_mut() {
                        Some(k) => k.seal(i, d),
                        None => d.to_vec(),
                    };
                    if wire.len() > K5P_PATH_PAYLOAD && k5p.is_some() {
                        return Err(format!(
                            "outer packet of {} bytes exceeds the K5P path payload",
                            wire.len()
                        ));
                    }
                    // Keep the handshake itself lossless so every run is
                    // comparable; loss starts once both ends are connected.
                    let lossy = me.connected && other.connected;
                    if lossy && rng.per_mille(sc.loss_per_mille) {
                        dropped += 1;
                        continue;
                    }
                    let mut at = now + sc.one_way;
                    if lossy && rng.per_mille(sc.reorder_per_mille) {
                        at += sc.one_way * 2;
                        reordered += 1;
                    }
                    seq += 1;
                    other.inbound.insert((at, seq), wire);
                }
                if !more {
                    break;
                }
            }
        }

        if c_fin && s_finished {
            break;
        }

        // 7. Advance the virtual clock when nothing can happen now.
        if !progressed {
            let mut next: Option<Instant> = None;
            let mut consider = |t: Option<Instant>| {
                if let Some(t) = t {
                    let t = t.max(now);
                    next = Some(next.map_or(t, |n: Instant| n.min(t)));
                }
            };
            for p in peers.iter_mut() {
                consider(p.inbound.first_key_value().map(|(k, _)| k.0));
                if let Some((_, c)) = p.conn.as_mut() {
                    consider(c.poll_timeout());
                }
            }
            if let Some(ca) = connected_at {
                if c_sent < PAYLOAD {
                    let ticks = (now - ca).as_millis() / PACE_TICK.as_millis() + 1;
                    consider(Some(ca + PACE_TICK * ticks as u32));
                }
            }
            if transfer_running {
                consider(next_rekey);
                if let Some(p) = &pending {
                    consider(Some(p.peer_install_at));
                }
            }
            match next {
                Some(t) if t > now => now = t,
                Some(_) => now += Duration::from_micros(100),
                None => return Err("stalled: nothing scheduled".into()),
            }
        }
    }

    // ---- Checks -----------------------------------------------------------
    let mut fail = Vec::new();
    if s_rx != payload {
        fail.push(format!(
            "server received {} bytes that differ from the {} sent",
            s_rx.len(),
            PAYLOAD
        ));
    }
    if c_rx != payload {
        fail.push(format!(
            "client's echo of {} bytes differs from the {} sent",
            c_rx.len(),
            PAYLOAD
        ));
    }
    if rekeys_done < MIN_REKEYS {
        fail.push(format!(
            "only {rekeys_done} re-handshakes completed, need {MIN_REKEYS}"
        ));
    }
    let st = |i: usize| &peers[i].keys.stats;
    let gens: Vec<u64> = (0..2)
        .flat_map(|i| {
            [
                st(i).max_tx_gen.load(Relaxed),
                st(i).max_rx_gen.load(Relaxed),
            ]
        })
        .collect();
    match k5p.as_ref() {
        None => {
            // Every forced update must be visible in the generations both
            // sides actually sealed and opened with, and every generation
            // from 2 up must have come from outside at a re-handshake.
            if fresh_generations < MIN_REKEYS {
                fail.push(format!(
                    "only {fresh_generations} generations were supplied from outside mid-transfer"
                ));
            }
            if gens.iter().any(|&g| g < rekeys_done) {
                fail.push(format!("max generations (c tx, c rx, s tx, s rx) = {gens:?}, fewer than {rekeys_done} updates"));
            }
            if gens.iter().any(|&g| g != gens[0]) {
                fail.push(format!("sides ended on different generations: {gens:?}"));
            }
            if sc.flip_before_peer_has_key
                && st(0).rx_unresolved.load(Relaxed) + st(1).rx_unresolved.load(Relaxed) == 0
            {
                fail.push("expected packets under a not-yet-supplied key; saw none".into());
            }
        }
        Some(k) => {
            if (k.rx_sessions.len() as u64) < MIN_REKEYS + 1 {
                fail.push(format!(
                    "packets opened under only {} K5P sessions",
                    k.rx_sessions.len()
                ));
            }
            // quinn-proto's own early "routine" update (10..1000 packets) may
            // happen once; nothing else may touch QUIC keys.
            if gens.iter().any(|&g| g > 1) {
                fail.push(format!(
                    "QUIC keys moved beyond generation 1 in null mode: {gens:?}"
                ));
            }
        }
    }
    for i in 0..2 {
        if st(i).rx_auth_fail.load(Relaxed) != 0 {
            fail.push(format!(
                "{} 1-RTT packets failed authentication on side {i}",
                st(i).rx_auth_fail.load(Relaxed)
            ));
        }
    }

    // ---- Report ------------------------------------------------------------
    let elapsed = now - t0;
    out.line(format!(
        "virtual time {:.3} s, {} loop iterations",
        elapsed.as_secs_f64(),
        iters
    ));
    out.line(format!(
        "stream: {} B client->server and {} B back, byte-exact: {}",
        s_rx.len(),
        c_rx.len(),
        s_rx == payload && c_rx == payload
    ));
    out.line(format!(
        "handshake datagrams before Connected: client {}, server {}",
        handshake_dgrams[0], handshake_dgrams[1]
    ));
    out.line(format!(
        "re-handshakes completed: {rekeys_done} (fresh QUIC generations supplied from outside: {fresh_generations})"
    ));
    out.line(format!(
        "link: dropped {dropped}, reordered {reordered}, largest QUIC datagram {max_dgram} B"
    ));
    for (i, who) in ["client", "server"].iter().enumerate() {
        let s = st(i);
        let pk = s.tx_packets.load(Relaxed).max(1);
        out.line(format!(
            "{who}: next_1rtt_keys calls {}, max gen tx {} rx {}, unresolved-key opens {}, auth failures {}",
            s.next_key_calls.load(Relaxed),
            s.max_tx_gen.load(Relaxed),
            s.max_rx_gen.load(Relaxed),
            s.rx_unresolved.load(Relaxed),
            s.rx_auth_fail.load(Relaxed)
        ));
        out.line(format!(
            "{who}: 1-RTT packets by generation sent {:?}",
            s.tx_by_gen.lock().unwrap()
        ));
        out.line(format!(
            "{who}: 1-RTT packets {}, mean header {:.2} B, mean tag {:.2} B, mean frames+padding {:.1} B, header sizes {:?}",
            pk,
            s.tx_header_bytes.load(Relaxed) as f64 / pk as f64,
            s.tx_tag_bytes.load(Relaxed) as f64 / pk as f64,
            s.tx_body_bytes.load(Relaxed) as f64 / pk as f64,
            s.header_len_hist.lock().unwrap()
        ));
        if let Some((_, c)) = peers[i].conn.as_ref() {
            let cs = c.stats();
            out.line(format!(
                "{who}: udp tx {} datagrams / {} B; frames tx: stream {}, ack {}, ping {}, max_data {}, max_stream_data {}, new_connection_id {}",
                cs.udp_tx.datagrams,
                cs.udp_tx.bytes,
                cs.frame_tx.stream,
                cs.frame_tx.acks,
                cs.frame_tx.ping,
                cs.frame_tx.max_data,
                cs.frame_tx.max_stream_data,
                cs.frame_tx.new_connection_id
            ));
            out.line(format!(
                "{who}: rtt {:?}, lost packets {}",
                cs.path.rtt, cs.path.lost_packets
            ));
        }
    }
    // Data-direction efficiency: client->server carries the 1 MiB once.
    {
        let s = st(0);
        let pk = s.tx_packets.load(Relaxed) as f64;
        let wire_quic = (s.tx_header_bytes.load(Relaxed)
            + s.tx_body_bytes.load(Relaxed)
            + s.tx_tag_bytes.load(Relaxed)) as f64;
        out.line(format!(
            "client->server QUIC bytes per app byte: {:.4} ({:.1} B QUIC overhead per 1-RTT packet)",
            wire_quic / PAYLOAD as f64,
            (wire_quic - PAYLOAD as f64) / pk
        ));
    }
    if let Some(k) = k5p.as_ref() {
        out.line(format!(
            "K5P sim: {} packets, re-handshakes {}, sessions seen by receivers {:?}, stale drops {}, mean zero padding {:.2} B, largest outer packet {} B",
            k.packets,
            k.rehandshakes,
            k.rx_sessions,
            k.rx_stale,
            k.pad_bytes as f64 / k.packets.max(1) as f64,
            k.max_outer
        ));
    }
    if fail.is_empty() {
        Ok(out)
    } else {
        for l in &out.lines {
            println!("    {l}");
        }
        Err(fail.join("; "))
    }
}

fn read_all(
    c: &mut Connection,
    sid: StreamId,
    into: &mut Vec<u8>,
    fin: &mut bool,
) -> Result<bool, String> {
    let mut rs = c.recv_stream(sid);
    let mut chunks = match rs.read(true) {
        Ok(ch) => ch,
        Err(e) => return Err(format!("read: {e}")),
    };
    let mut got = false;
    loop {
        match chunks.next(usize::MAX) {
            Ok(Some(chunk)) => {
                into.extend_from_slice(&chunk.bytes);
                got = true;
            }
            Ok(None) => {
                *fin = true;
                got = true;
                break;
            }
            Err(ReadError::Blocked) => break,
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    let _ = chunks.finalize();
    Ok(got)
}

// The secret for a peer that installs it late (scenario A2) waits here.
thread_local! {
    static STASH: std::cell::RefCell<BTreeMap<u64, [u8; 32]>> = const { std::cell::RefCell::new(BTreeMap::new()) };
}
fn stash_secret(g: u64, s: [u8; 32]) {
    STASH.with(|m| m.borrow_mut().insert(g, s));
}
fn take_secret(g: u64) -> [u8; 32] {
    STASH
        .with(|m| m.borrow_mut().remove(&g))
        .expect("stashed secret")
}

fn main() -> ExitCode {
    let mut failed = 0;
    for sc in SCENARIOS {
        STASH.with(|m| m.borrow_mut().clear());
        println!("== {}", sc.name);
        match run(sc) {
            Ok(o) => {
                for l in o.lines {
                    println!("    {l}");
                }
                println!("    PASS");
            }
            Err(e) => {
                println!("    FAIL: {e}");
                failed += 1;
            }
        }
    }
    if failed == 0 {
        println!("ALL {} SCENARIOS PASS", SCENARIOS.len());
        ExitCode::SUCCESS
    } else {
        println!("{failed} SCENARIO(S) FAILED");
        ExitCode::FAILURE
    }
}
