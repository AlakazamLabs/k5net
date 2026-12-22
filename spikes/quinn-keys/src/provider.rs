//! A quinn-proto crypto provider with no TLS: every key comes from outside.
//!
//! In k5net the outside is the K5P session (its exporter); here it is the test
//! harness, which plays K5P. Two protections:
//!
//! - `Aead`: QUIC packets are sealed by quinn-proto with ChaCha20-Poly1305 and
//!   ChaCha20 header protection, keyed from secrets we install per generation.
//! - `Null`: QUIC packets carry no tag and no header protection; K5P's own
//!   transport packet is the only seal ("sealed once").
//!
//! The 1-RTT keys of generation `g` are looked up lazily from the `KeySource`
//! the first time quinn-proto uses them, because quinn-proto asks for the next
//! generation one step ahead (at handshake completion and at every update),
//! long before K5P's next re-handshake has produced it.

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};

use bytes::BytesMut;
use quinn_proto::crypto::{
    self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey, HmacKey,
    KeyPair, Keys, PacketKey, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use ring::{aead, hkdf, hmac};

pub const QUIC_V1: u32 = 1;
const TAG_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protection {
    Aead,
    Null,
}

// ---------------------------------------------------------------------------
// Key derivation (HKDF-SHA256). Labels are spike-local; K5P would use its own.

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

pub fn expand(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret);
    let info = [b"quinn-keys spike ".as_slice(), label, context];
    prk.expand(&info, Len(out.len()))
        .expect("hkdf output length")
        .fill(out)
        .expect("hkdf fill");
}

fn secret32(secret: &[u8; 32], label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand(secret, label, context, &mut out);
    out
}

/// Direction labels: client-to-server and server-to-client.
fn dirs(side: Side) -> (&'static [u8], &'static [u8]) {
    match side {
        Side::Client => (b"c2s", b"s2c"),
        Side::Server => (b"s2c", b"c2s"),
    }
}

// ---------------------------------------------------------------------------
// Statistics shared between a side's provider objects and the harness.

#[derive(Default)]
pub struct Stats {
    /// Calls of `Session::next_1rtt_keys` (quinn-proto asking for the next generation).
    pub next_key_calls: AtomicU64,
    /// Highest 1-RTT generation this side has sealed / opened a packet with.
    pub max_tx_gen: AtomicU64,
    pub max_rx_gen: AtomicU64,
    /// Decryption attempts with a generation the outside had not supplied yet.
    pub rx_unresolved: AtomicU64,
    /// 1-RTT packets that failed authentication.
    pub rx_auth_fail: AtomicU64,
    /// 1-RTT packets sealed, and their bytes split into header (incl. packet
    /// number), body (frames incl. padding) and tag.
    pub tx_packets: AtomicU64,
    pub tx_header_bytes: AtomicU64,
    pub tx_body_bytes: AtomicU64,
    pub tx_tag_bytes: AtomicU64,
    pub header_len_hist: Mutex<BTreeMap<usize, u64>>,
    pub tx_by_gen: Mutex<BTreeMap<u64, u64>>,
    pub rx_by_gen: Mutex<BTreeMap<u64, u64>>,
}

fn bump(map: &Mutex<BTreeMap<u64, u64>>, k: u64) {
    *map.lock().unwrap().entry(k).or_default() += 1;
}

/// The keys one side holds, as K5P would hand them over: a pre-shared secret
/// for the Initial and Handshake spaces, and one 32-byte secret per 1-RTT
/// generation.
pub struct KeySource {
    pub protection: Protection,
    psk: [u8; 32],
    secrets: Mutex<BTreeMap<u64, [u8; 32]>>,
    pub stats: Stats,
}

impl KeySource {
    pub fn new(protection: Protection, psk: [u8; 32]) -> Arc<Self> {
        Arc::new(Self {
            protection,
            psk,
            secrets: Mutex::new(BTreeMap::new()),
            stats: Stats::default(),
        })
    }

    /// Install the secret of 1-RTT generation `generation`. Returns false if
    /// it was already installed (with the same bytes); a different secret for
    /// an installed generation is a harness bug and panics.
    pub fn install(&self, generation: u64, secret: [u8; 32]) -> bool {
        let mut s = self.secrets.lock().unwrap();
        match s.get(&generation) {
            Some(old) => {
                assert!(
                    old == &secret,
                    "generation {generation} installed twice with different secrets"
                );
                false
            }
            None => {
                s.insert(generation, secret);
                true
            }
        }
    }

    pub fn is_installed(&self, generation: u64) -> bool {
        self.secrets.lock().unwrap().contains_key(&generation)
    }

    /// The secret installed for `generation`, if any.
    pub fn secret(&self, generation: u64) -> Option<[u8; 32]> {
        self.secrets.lock().unwrap().get(&generation).copied()
    }
}

// ---------------------------------------------------------------------------
// Packet keys.

struct AeadPacketKey {
    key: aead::LessSafeKey,
    iv: [u8; 12],
}

impl AeadPacketKey {
    fn new(secret: &[u8; 32], dir: &[u8]) -> Self {
        let mut k = [0u8; 32];
        let mut iv = [0u8; 12];
        expand(secret, b"key ", dir, &mut k);
        expand(secret, b"iv ", dir, &mut iv);
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &k).expect("key"),
        );
        Self { key, iv }
    }

    fn nonce(&self, pn: u64) -> aead::Nonce {
        let mut n = self.iv;
        for (i, b) in pn.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        aead::Nonce::assume_unique_for_key(n)
    }

    fn seal(&self, pn: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let body_len = rest.len() - TAG_LEN;
        let (body, tag_out) = rest.split_at_mut(body_len);
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce(pn), aead::Aad::from(&*header), body)
            .expect("seal");
        tag_out.copy_from_slice(tag.as_ref());
    }

    fn open(&self, pn: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        let plain_len = self
            .key
            .open_in_place(self.nonce(pn), aead::Aad::from(header), &mut payload[..])
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(plain_len);
        Ok(())
    }
}

/// Initial and Handshake space keys (fixed for the life of the space).
enum FixedPacketKey {
    Aead(AeadPacketKey),
    Null,
}

impl PacketKey for FixedPacketKey {
    fn encrypt(&self, pn: u64, buf: &mut [u8], header_len: usize) {
        if let Self::Aead(k) = self {
            k.seal(pn, buf, header_len)
        }
    }
    fn decrypt(&self, pn: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        match self {
            Self::Aead(k) => k.open(pn, header, payload),
            Self::Null => Ok(()),
        }
    }
    fn tag_len(&self) -> usize {
        match self {
            Self::Aead(_) => TAG_LEN,
            Self::Null => 0,
        }
    }
    fn confidentiality_limit(&self) -> u64 {
        1 << 40
    }
    fn integrity_limit(&self) -> u64 {
        1 << 36
    }
}

/// A 1-RTT packet key of one generation and direction, resolved from the
/// `KeySource` on first use.
struct OneRttKey {
    generation: u64,
    dir: &'static [u8],
    local: bool,
    src: Arc<KeySource>,
    cell: OnceLock<Option<AeadPacketKey>>,
}

impl OneRttKey {
    fn resolve(&self) -> Option<Option<&AeadPacketKey>> {
        if let Some(k) = self.cell.get() {
            return Some(k.as_ref());
        }
        let k = match self.src.protection {
            Protection::Null => None,
            Protection::Aead => Some(AeadPacketKey::new(
                &self.src.secret(self.generation)?,
                self.dir,
            )),
        };
        Some(self.cell.get_or_init(|| k).as_ref())
    }
}

impl PacketKey for OneRttKey {
    fn encrypt(&self, pn: u64, buf: &mut [u8], header_len: usize) {
        debug_assert!(self.local);
        let k = self.resolve().unwrap_or_else(|| {
            panic!(
                "quinn-proto sealed with 1-RTT generation {} before the outside supplied it",
                self.generation
            )
        });
        let st = &self.src.stats;
        let tag = self.tag_len();
        st.tx_packets.fetch_add(1, Relaxed);
        st.tx_header_bytes.fetch_add(header_len as u64, Relaxed);
        st.tx_body_bytes
            .fetch_add((buf.len() - header_len - tag) as u64, Relaxed);
        st.tx_tag_bytes.fetch_add(tag as u64, Relaxed);
        *st.header_len_hist
            .lock()
            .unwrap()
            .entry(header_len)
            .or_default() += 1;
        st.max_tx_gen.fetch_max(self.generation, Relaxed);
        bump(&st.tx_by_gen, self.generation);
        if let Some(k) = k {
            k.seal(pn, buf, header_len);
        }
    }

    fn decrypt(&self, pn: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        debug_assert!(!self.local);
        let st = &self.src.stats;
        let Some(k) = self.resolve() else {
            st.rx_unresolved.fetch_add(1, Relaxed);
            return Err(CryptoError);
        };
        if let Some(k) = k {
            if let Err(e) = k.open(pn, header, payload) {
                st.rx_auth_fail.fetch_add(1, Relaxed);
                return Err(e);
            }
        }
        st.max_rx_gen.fetch_max(self.generation, Relaxed);
        bump(&st.rx_by_gen, self.generation);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        match self.src.protection {
            Protection::Aead => TAG_LEN,
            Protection::Null => 0,
        }
    }

    // K5P re-handshakes every 120 s, far below any AEAD limit, so quinn-proto's
    // own limit-driven update must never fire (it would seal with a generation
    // the outside has not supplied). quinn-proto starts its next routine update
    // at confidentiality_limit - 10_000 packets (connection/mod.rs:3580).
    fn confidentiality_limit(&self) -> u64 {
        1 << 62
    }
    fn integrity_limit(&self) -> u64 {
        1 << 36
    }
}

// ---------------------------------------------------------------------------
// Header protection.

struct ChaChaHeaderKey(aead::quic::HeaderProtectionKey);

impl ChaChaHeaderKey {
    fn new(secret: &[u8; 32], dir: &[u8]) -> Self {
        let mut k = [0u8; 32];
        expand(secret, b"hp ", dir, &mut k);
        Self(aead::quic::HeaderProtectionKey::new(&aead::quic::CHACHA20, &k).expect("hp key"))
    }

    fn mask(&self, pn_offset: usize, packet: &[u8]) -> [u8; 5] {
        let s = pn_offset + 4;
        self.0.new_mask(&packet[s..s + 16]).expect("hp mask")
    }
}

fn first_byte_bits(first: u8) -> u8 {
    if first & 0x80 != 0 { 0x0f } else { 0x1f }
}

impl HeaderKey for ChaChaHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let mask = self.mask(pn_offset, packet);
        packet[0] ^= mask[0] & first_byte_bits(packet[0]);
        let pn_len = (packet[0] & 0x03) as usize + 1;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let mask = self.mask(pn_offset, packet);
        let pn_len = (packet[0] & 0x03) as usize + 1;
        packet[0] ^= mask[0] & first_byte_bits(packet[0]);
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }
    fn sample_size(&self) -> usize {
        16
    }
}

struct NullHeaderKey;
impl HeaderKey for NullHeaderKey {
    fn decrypt(&self, _: usize, _: &mut [u8]) {}
    fn encrypt(&self, _: usize, _: &mut [u8]) {}
    fn sample_size(&self) -> usize {
        0
    }
}

fn header_key(p: Protection, secret: &[u8; 32], dir: &[u8]) -> Box<dyn HeaderKey> {
    match p {
        Protection::Aead => Box::new(ChaChaHeaderKey::new(secret, dir)),
        Protection::Null => Box::new(NullHeaderKey),
    }
}

fn fixed_keys(p: Protection, secret: &[u8; 32], side: Side) -> Keys {
    let (l, r) = dirs(side);
    let pk = |d: &[u8]| -> Box<dyn PacketKey> {
        match p {
            Protection::Aead => Box::new(FixedPacketKey::Aead(AeadPacketKey::new(secret, d))),
            Protection::Null => Box::new(FixedPacketKey::Null),
        }
    };
    Keys {
        header: KeyPair {
            local: header_key(p, secret, l),
            remote: header_key(p, secret, r),
        },
        packet: KeyPair {
            local: pk(l),
            remote: pk(r),
        },
    }
}

fn initial_keys(src: &KeySource, dst_cid: &ConnectionId, side: Side) -> Keys {
    // Keyed by the pre-shared secret, not RFC 9001's public salt: an outsider
    // can't read even our Initial packets.
    let s = secret32(&src.psk, b"initial", dst_cid);
    fixed_keys(src.protection, &s, side)
}

// ---------------------------------------------------------------------------
// The session: a three-message exchange carried in CRYPTO frames.
//
//   Initial    C -> S  HELLO   client transport parameters
//   Initial    S -> C  PARAMS  server transport parameters
//   Handshake  S -> C  FIN_S   HMAC over HELLO || PARAMS
//   Handshake  C -> S  FIN_C   HMAC over HELLO || PARAMS
//
// Each message is [type u8][len u16 BE][body].

const HELLO: u8 = 1;
const PARAMS: u8 = 2;
const FIN_S: u8 = 3;
const FIN_C: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum St {
    ClientStart,
    ClientSentHello,
    ClientGotParams,
    ClientHandshakeKeys,
    ServerStart,
    ServerGotHello,
    ServerSentParams,
    ServerSentFin,
    Done,
}

pub struct ExtSession {
    side: Side,
    src: Arc<KeySource>,
    local_tp: Vec<u8>,
    peer_tp: Option<TransportParameters>,
    rx: Vec<u8>,
    transcript: Vec<u8>,
    state: St,
    fin_s_ok: bool,
    got_peer_data: bool,
    next_generation: u64,
}

pub struct HandshakeInfo;

fn hs_err(reason: &str) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(0x28),
        frame: None,
        reason: reason.into(),
    }
}

fn frame(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(3 + body.len());
    v.push(ty);
    v.extend_from_slice(
        &u16::try_from(body.len())
            .expect("message too long")
            .to_be_bytes(),
    );
    v.extend_from_slice(body);
    v
}

impl ExtSession {
    fn new(side: Side, src: Arc<KeySource>, params: &TransportParameters) -> Self {
        let mut local_tp = Vec::new();
        params.write(&mut local_tp);
        Self {
            side,
            src,
            local_tp,
            peer_tp: None,
            rx: Vec::new(),
            transcript: Vec::new(),
            state: if side == Side::Client {
                St::ClientStart
            } else {
                St::ServerStart
            },
            fin_s_ok: false,
            got_peer_data: false,
            next_generation: 1,
        }
    }

    fn fin_mac(&self, dir: &[u8]) -> hmac::Tag {
        let k = secret32(&self.src.psk, b"finished ", dir);
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &k), &self.transcript)
    }

    fn handshake_keys(&self) -> Keys {
        let s = secret32(&self.src.psk, b"handshake", &[]);
        fixed_keys(self.src.protection, &s, self.side)
    }

    fn one_rtt_pair(&self, generation: u64) -> KeyPair<Box<dyn PacketKey>> {
        let (l, r) = dirs(self.side);
        let mk = |dir, local| -> Box<dyn PacketKey> {
            Box::new(OneRttKey {
                generation,
                dir,
                local,
                src: self.src.clone(),
                cell: OnceLock::new(),
            })
        };
        KeyPair {
            local: mk(l, true),
            remote: mk(r, false),
        }
    }

    fn one_rtt_keys(&self) -> Keys {
        // Header protection keys never change on a QUIC key update
        // (RFC 9001 §6), so they come from generation 0's secret.
        let (l, r) = dirs(self.side);
        let header = match self.src.protection {
            Protection::Null => KeyPair {
                local: header_key(Protection::Null, &[0; 32], l),
                remote: header_key(Protection::Null, &[0; 32], r),
            },
            Protection::Aead => {
                let s0 = self
                    .src
                    .secret(0)
                    .expect("the outside must supply generation 0 before the handshake completes");
                KeyPair {
                    local: header_key(Protection::Aead, &s0, l),
                    remote: header_key(Protection::Aead, &s0, r),
                }
            }
        };
        Keys {
            header,
            packet: self.one_rtt_pair(0),
        }
    }

    fn handle_message(&mut self, ty: u8, msg: &[u8]) -> Result<bool, TransportError> {
        let body = &msg[3..];
        match (self.state, ty) {
            (St::ServerStart, HELLO) => {
                self.peer_tp = Some(TransportParameters::read(Side::Server, &mut &body[..])?);
                self.transcript.extend_from_slice(msg);
                self.state = St::ServerGotHello;
                Ok(true)
            }
            (St::ClientSentHello, PARAMS) => {
                self.peer_tp = Some(TransportParameters::read(Side::Client, &mut &body[..])?);
                self.transcript.extend_from_slice(msg);
                self.state = St::ClientGotParams;
                Ok(true)
            }
            (St::ClientGotParams | St::ClientHandshakeKeys, FIN_S) => {
                let k = secret32(&self.src.psk, b"finished ", b"s2c");
                hmac::verify(
                    &hmac::Key::new(hmac::HMAC_SHA256, &k),
                    &self.transcript,
                    body,
                )
                .map_err(|_| hs_err("bad server finished"))?;
                self.fin_s_ok = true;
                Ok(false)
            }
            (St::ServerSentFin, FIN_C) => {
                let k = secret32(&self.src.psk, b"finished ", b"c2s");
                hmac::verify(
                    &hmac::Key::new(hmac::HMAC_SHA256, &k),
                    &self.transcript,
                    body,
                )
                .map_err(|_| hs_err("bad client finished"))?;
                self.state = St::Done;
                Ok(false)
            }
            (s, t) => Err(hs_err(&format!(
                "unexpected handshake message {t} in state {s:?}"
            ))),
        }
    }
}

impl crypto::Session for ExtSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(&self.src, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.got_peer_data
            .then(|| Box::new(HandshakeInfo) as Box<dyn Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.state != St::Done
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.rx.extend_from_slice(buf);
        let mut newly_ready = false;
        loop {
            if self.rx.len() < 3 {
                break;
            }
            let len = u16::from_be_bytes([self.rx[1], self.rx[2]]) as usize;
            if self.rx.len() < 3 + len {
                break;
            }
            let msg: Vec<u8> = self.rx.drain(..3 + len).collect();
            if self.handle_message(msg[0], &msg)? && !self.got_peer_data {
                self.got_peer_data = true;
                newly_ready = true;
            }
        }
        Ok(newly_ready)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_tp)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match self.state {
            St::ClientStart => {
                let m = frame(HELLO, &self.local_tp);
                self.transcript.extend_from_slice(&m);
                buf.extend_from_slice(&m);
                self.state = St::ClientSentHello;
                None
            }
            St::ClientGotParams => {
                self.state = St::ClientHandshakeKeys;
                Some(self.handshake_keys())
            }
            St::ClientHandshakeKeys if self.fin_s_ok => {
                buf.extend_from_slice(&frame(FIN_C, self.fin_mac(b"c2s").as_ref()));
                self.state = St::Done;
                Some(self.one_rtt_keys())
            }
            St::ServerGotHello => {
                let m = frame(PARAMS, &self.local_tp);
                self.transcript.extend_from_slice(&m);
                buf.extend_from_slice(&m);
                self.state = St::ServerSentParams;
                Some(self.handshake_keys())
            }
            St::ServerSentParams => {
                buf.extend_from_slice(&frame(FIN_S, self.fin_mac(b"s2c").as_ref()));
                self.state = St::ServerSentFin;
                Some(self.one_rtt_keys())
            }
            _ => None,
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        // quinn-proto calls this at handshake completion (to precompute) and at
        // every key update, always one generation ahead of the one in use.
        let g = self.next_generation;
        self.next_generation += 1;
        self.src.stats.next_key_calls.fetch_add(1, Relaxed);
        Some(self.one_rtt_pair(g))
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_start) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut packet = header.to_vec();
        packet.extend_from_slice(&payload[..tag_start]);
        let want = retry_tag(&self.src.psk, orig_dst_cid, &packet);
        ct_eq(&want, &payload[tag_start..])
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        if output.len() > 255 * 32 {
            return Err(ExportKeyingMaterialError);
        }
        let mut l = b"exporter ".to_vec();
        l.extend_from_slice(label);
        expand(&self.src.psk, &l, context, output);
        Ok(())
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn retry_tag(psk: &[u8; 32], orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
    let k = secret32(psk, b"retry", &[]);
    let mut data = vec![orig_dst_cid.len() as u8];
    data.extend_from_slice(orig_dst_cid);
    data.extend_from_slice(packet);
    let t = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &k), &data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&t.as_ref()[..16]);
    out
}

// ---------------------------------------------------------------------------
// The config objects quinn-proto asks for.

pub struct ExtClientConfig {
    pub src: Arc<KeySource>,
}

impl crypto::ClientConfig for ExtClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != QUIC_V1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        Ok(Box::new(ExtSession::new(
            Side::Client,
            self.src.clone(),
            params,
        )))
    }
}

pub struct ExtServerConfig {
    pub src: Arc<KeySource>,
}

impl crypto::ServerConfig for ExtServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        if version != QUIC_V1 {
            return Err(UnsupportedVersion);
        }
        Ok(initial_keys(&self.src, dst_cid, Side::Server))
    }

    fn retry_tag(&self, _version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        retry_tag(&self.src.psk, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        Box::new(ExtSession::new(Side::Server, self.src.clone(), params))
    }
}

/// Stateless-reset token key (EndpointConfig requires one).
pub struct ResetKey(hmac::Key);
impl ResetKey {
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(hmac::Key::new(
            hmac::HMAC_SHA256,
            &secret32(secret, b"reset", &[]),
        ))
    }
}
impl HmacKey for ResetKey {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        out.copy_from_slice(hmac::sign(&self.0, data).as_ref());
    }
    fn signature_len(&self) -> usize {
        32
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        hmac::verify(&self.0, data, signature).map_err(|_| CryptoError)
    }
}

/// Retry / NEW_TOKEN token key (ServerConfig requires one).
pub struct TokenKey([u8; 32]);
impl TokenKey {
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(secret32(secret, b"token", &[]))
    }
}
struct TokenAead(aead::LessSafeKey);
impl HandshakeTokenKey for TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        let k = secret32(&self.0, b"token aead", random_bytes);
        Box::new(TokenAead(aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &k).expect("key"),
        )))
    }
}
impl AeadKey for TokenAead {
    fn seal(&self, data: &mut Vec<u8>, ad: &[u8]) -> Result<(), CryptoError> {
        // A fresh key per token (derived from its random bytes), so a zero nonce is safe.
        let n = aead::Nonce::assume_unique_for_key([0; 12]);
        self.0
            .seal_in_place_append_tag(n, aead::Aad::from(ad), data)
            .map_err(|_| CryptoError)
    }
    fn open<'a>(&self, data: &'a mut [u8], ad: &[u8]) -> Result<&'a mut [u8], CryptoError> {
        let n = aead::Nonce::assume_unique_for_key([0; 12]);
        self.0
            .open_in_place(n, aead::Aad::from(ad), data)
            .map_err(|_| CryptoError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_key_round_trip_and_tamper() {
        let k = AeadPacketKey::new(&[7; 32], b"c2s");
        let mut buf = b"HEADERpayload bytes".to_vec();
        buf.extend_from_slice(&[0; TAG_LEN]);
        k.seal(42, &mut buf, 6);
        let (h, p) = buf.split_at(6);
        let mut pl = BytesMut::from(p);
        k.open(42, h, &mut pl).expect("open");
        assert_eq!(&pl[..], b"payload bytes");
        let mut pl = BytesMut::from(p);
        assert!(
            k.open(43, h, &mut pl).is_err(),
            "wrong packet number must fail"
        );
    }

    #[test]
    fn header_protection_round_trip() {
        for first in [0x41u8, 0xc3] {
            let k = ChaChaHeaderKey::new(&[9; 32], b"s2c");
            let mut p = vec![0u8; 64];
            p[0] = first;
            for (i, b) in p.iter_mut().enumerate().skip(1) {
                *b = i as u8;
            }
            let orig = p.clone();
            k.encrypt(5, &mut p);
            assert_ne!(p, orig);
            k.decrypt(5, &mut p);
            assert_eq!(p, orig);
        }
    }

    #[test]
    fn token_aead_round_trip() {
        let tk = TokenKey::new(&[1; 32]);
        let a = tk.aead_from_hkdf(b"rand");
        let mut d = b"token".to_vec();
        a.seal(&mut d, b"ad").unwrap();
        let b = tk.aead_from_hkdf(b"rand");
        assert_eq!(b.open(&mut d, b"ad").unwrap(), b"token");
    }

    #[test]
    fn unresolved_generation_fails_closed() {
        let src = KeySource::new(Protection::Aead, [3; 32]);
        let k = OneRttKey {
            generation: 5,
            dir: b"c2s",
            local: false,
            src: src.clone(),
            cell: OnceLock::new(),
        };
        let mut pl = BytesMut::from(&[0u8; 32][..]);
        assert!(k.decrypt(1, b"h", &mut pl).is_err());
        assert_eq!(src.stats.rx_unresolved.load(Relaxed), 1);
    }
}
