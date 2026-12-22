//! Wire formats: exact parsing and building of every K5P message.
//!
//! Everything here is structure only. A parser checks lengths, the fixed header bytes
//! and the fields the specification says must be zero, and nothing else: no key is
//! used and no state is touched, so a refused input changes nothing.
//!
//! Section numbers in the comments refer to `spec/k5p-v1.md`.

use core::fmt;

/// Length of an INIT message (§4.1).
pub const INIT_LEN: usize = 1400;
/// Length of a RESP message (§4.2).
pub const RESP_LEN: usize = 1372;
/// Length of a CONF message (§4.5).
pub const CONF_LEN: usize = 184;
/// Length of a cookie reply (§4.6).
pub const COOKIE_REPLY_LEN: usize = 64;
/// Length of a cookie request (§4.7).
pub const COOKIE_REQUEST_LEN: usize = 64;
/// Length of the biscuit carried in RESP and CONF (§4.4).
pub const BISCUIT_LEN: usize = 152;
/// Length of the biscuit's plaintext (§4.4).
pub const BISCUIT_PLAIN_LEN: usize = 128;
/// Length of payload 1, before sealing (§4.1).
pub const PAYLOAD1_LEN: usize = 64;
/// Length of payload 2, before sealing (§4.2).
pub const PAYLOAD2_LEN: usize = 24;
/// Length of the transport packet's clear header (§6).
pub const TRANSPORT_HEADER_LEN: usize = 16;
/// Length of an AEAD tag and of every MAC in this protocol.
pub const TAG_LEN: usize = 16;
/// The shortest datagram that is looked at at all (§4).
pub const MIN_DATAGRAM_LEN: usize = 16;
/// Length of a fragment's header, before its data (§4.8).
pub const FRAGMENT_HEADER_LEN: usize = 12;
/// Length of a control frame's header, before its body (§8.1).
pub const CONTROL_HEADER_LEN: usize = 14;
/// The four bytes that begin every control frame (§8.1).
pub const CONTROL_MARKER: [u8; 4] = [0x00, 0x4B, 0x35, 0x43];
/// The protocol version this crate speaks.
pub const VERSION: u8 = 1;

/// Why a byte string is not the message it was parsed as.
///
/// A parser returns the first check that failed. None of these carries any part of
/// the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The length is not the one the message requires.
    Length,
    /// The first byte is not this message's type.
    Type,
    /// The version byte is not 1.
    Version,
    /// The suite byte names no known suite.
    Suite,
    /// A bit or byte that must be zero is not.
    Reserved,
    /// A field holds a value outside its allowed range.
    Value,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            WireError::Length => "wrong length",
            WireError::Type => "wrong packet type",
            WireError::Version => "unknown version",
            WireError::Suite => "unknown suite",
            WireError::Reserved => "a reserved bit or byte is set",
            WireError::Value => "a field is out of range",
        };
        f.write_str(text)
    }
}

impl std::error::Error for WireError {}

/// The first byte of a datagram (§4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// INIT, `0x01`.
    Init = 0x01,
    /// RESP, `0x02`.
    Resp = 0x02,
    /// Cookie reply, `0x03`.
    CookieReply = 0x03,
    /// CONF, `0x04`.
    Conf = 0x04,
    /// Handshake fragment, `0x05`.
    Fragment = 0x05,
    /// Transport packet, `0x06`.
    Transport = 0x06,
    /// Cookie request, `0x07`.
    CookieRequest = 0x07,
}

impl PacketType {
    /// Reads the type of a datagram.
    ///
    /// A datagram shorter than 16 bytes, or with any other first byte, is refused:
    /// the caller drops it.
    pub fn of(datagram: &[u8]) -> Result<Self, WireError> {
        if datagram.len() < MIN_DATAGRAM_LEN {
            return Err(WireError::Length);
        }
        match datagram[0] {
            0x01 => Ok(PacketType::Init),
            0x02 => Ok(PacketType::Resp),
            0x03 => Ok(PacketType::CookieReply),
            0x04 => Ok(PacketType::Conf),
            0x05 => Ok(PacketType::Fragment),
            0x06 => Ok(PacketType::Transport),
            0x07 => Ok(PacketType::CookieRequest),
            _ => Err(WireError::Type),
        }
    }
}

/// The AEAD a handshake and its session use (§1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Suite {
    /// Suite 1: AES-256-GCM.
    AesGcm = 1,
    /// Suite 2: ChaCha20-Poly1305.
    ChaChaPoly = 2,
}

impl Suite {
    /// Reads a suite byte.
    pub fn from_byte(b: u8) -> Result<Self, WireError> {
        match b {
            1 => Ok(Suite::AesGcm),
            2 => Ok(Suite::ChaChaPoly),
            _ => Err(WireError::Suite),
        }
    }

    /// The suite's byte on the wire.
    pub fn byte(self) -> u8 {
        self as u8
    }
}

/// The suites a roster record lists (`k5p-control-v1.md` §3.3, `suites`): bit 0 is
/// suite 1, bit 1 is suite 2. A machine lists the suites of its own record; what it
/// knows of a peer's list is the record it holds for that peer (§4.1, "Which suite").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suites(u8);

impl Suites {
    /// Suite 1 alone. No machine writes this for itself (control §3.3: every machine
    /// lists suite 2), and a reader takes it all the same.
    pub const ONE: Suites = Suites(1);
    /// Suite 2 alone: what a machine without hardware AES lists.
    pub const TWO: Suites = Suites(2);
    /// Both: what a machine with hardware AES lists.
    pub const BOTH: Suites = Suites(3);

    /// Reads a record's `suites` byte: 1, 2 or 3.
    pub fn from_byte(b: u8) -> Result<Self, WireError> {
        match b {
            1..=3 => Ok(Suites(b)),
            _ => Err(WireError::Suite),
        }
    }

    /// The record's byte.
    pub fn byte(self) -> u8 {
        self.0
    }

    /// Whether the list has a suite.
    pub fn has(self, suite: Suite) -> bool {
        self.0 & (1 << (suite.byte() - 1)) != 0
    }

    /// The suite of an INIT between a machine with this list and one with `other`
    /// (§4.1): suite 1 if both list it, else suite 2 if both list it, else none. It
    /// follows from the two lists and from nothing else.
    pub fn pair(self, other: Suites) -> Option<Suite> {
        let both = Suites(self.0 & other.0);
        if both.has(Suite::AesGcm) {
            Some(Suite::AesGcm)
        } else if both.0 != 0 {
            Some(Suite::ChaChaPoly)
        } else {
            None
        }
    }
}

fn rd<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&b[off..off + N]);
    out
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(rd(b, off))
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(rd(b, off))
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(rd(b, off))
}

fn all_zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

fn exact<const N: usize>(b: &[u8]) -> Result<&[u8; N], WireError> {
    <&[u8; N]>::try_from(b).map_err(|_| WireError::Length)
}

// ---------------------------------------------------------------------------
// INIT (§4.1)
// ---------------------------------------------------------------------------

/// A parsed INIT (§4.1): 1400 bytes whose header passed step 1.
///
/// The sealed fields are returned as they are on the wire; opening them is the
/// handshake's work.
#[derive(Clone, Copy, Debug)]
pub struct Init<'a> {
    bytes: &'a [u8; INIT_LEN],
    suite: Suite,
}

impl<'a> Init<'a> {
    /// Parses an INIT: exact length, type, version, a known suite, flags zero.
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        let bytes = exact::<INIT_LEN>(b)?;
        if bytes[0] != PacketType::Init as u8 {
            return Err(WireError::Type);
        }
        if bytes[1] != VERSION {
            return Err(WireError::Version);
        }
        let suite = Suite::from_byte(bytes[2])?;
        if bytes[3] != 0 {
            return Err(WireError::Reserved);
        }
        Ok(Init { bytes, suite })
    }

    /// The whole message.
    pub fn as_bytes(&self) -> &'a [u8; INIT_LEN] {
        self.bytes
    }

    /// The suite the initiator chose.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The initiator's index for this handshake.
    pub fn sender_index(&self) -> u32 {
        rd_u32(self.bytes, 4)
    }

    /// Bytes 0..8, the first thing mixed into the transcript.
    pub fn header(&self) -> &'a [u8] {
        &self.bytes[0..8]
    }

    /// The initiator's ephemeral X25519 public key.
    pub fn e_i(&self) -> [u8; 32] {
        rd(self.bytes, 8)
    }

    /// The sealed ML-KEM encapsulation key, 1184 + 16 bytes.
    pub fn sealed_ek(&self) -> &'a [u8] {
        &self.bytes[40..1240]
    }

    /// The sealed static key, 32 + 16 bytes.
    pub fn sealed_s(&self) -> &'a [u8] {
        &self.bytes[1240..1288]
    }

    /// The sealed payload 1, 64 + 16 bytes.
    pub fn sealed_payload1(&self) -> &'a [u8] {
        &self.bytes[1288..1368]
    }

    /// What `mac1` covers: bytes 0..1368.
    pub fn mac1_input(&self) -> &'a [u8] {
        &self.bytes[0..1368]
    }

    /// `mac1`.
    pub fn mac1(&self) -> [u8; TAG_LEN] {
        rd(self.bytes, 1368)
    }

    /// What `mac2` covers, and what the duplicate filter's digest is taken over:
    /// bytes 0..1384.
    pub fn mac2_input(&self) -> &'a [u8] {
        &self.bytes[0..1384]
    }

    /// `mac2`; zeros when the initiator held no cookie.
    pub fn mac2(&self) -> [u8; TAG_LEN] {
        rd(self.bytes, 1384)
    }
}

/// The parts of an INIT that its builder supplies. Both MACs start as zeros and are
/// set afterwards with [`set_init_mac1`] and [`set_init_mac2`].
#[derive(Clone, Copy, Debug)]
pub struct InitParts<'a> {
    /// The suite.
    pub suite: Suite,
    /// The initiator's index for this handshake.
    pub sender_index: u32,
    /// The ephemeral X25519 public key.
    pub e_i: &'a [u8; 32],
    /// The sealed encapsulation key.
    pub sealed_ek: &'a [u8; 1200],
    /// The sealed static key.
    pub sealed_s: &'a [u8; 48],
    /// The sealed payload 1.
    pub sealed_payload1: &'a [u8; 80],
}

/// Writes the first eight bytes of an INIT, which are mixed into the transcript
/// before anything is sealed.
pub fn init_header(suite: Suite, sender_index: u32) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0] = PacketType::Init as u8;
    h[1] = VERSION;
    h[2] = suite.byte();
    h[4..8].copy_from_slice(&sender_index.to_le_bytes());
    h
}

/// Builds an INIT with both MACs zero.
pub fn build_init(p: &InitParts<'_>) -> [u8; INIT_LEN] {
    let mut m = [0u8; INIT_LEN];
    m[0..8].copy_from_slice(&init_header(p.suite, p.sender_index));
    m[8..40].copy_from_slice(p.e_i);
    m[40..1240].copy_from_slice(p.sealed_ek);
    m[1240..1288].copy_from_slice(p.sealed_s);
    m[1288..1368].copy_from_slice(p.sealed_payload1);
    m
}

/// Writes `mac1` into an INIT.
pub fn set_init_mac1(m: &mut [u8; INIT_LEN], mac1: &[u8; TAG_LEN]) {
    m[1368..1384].copy_from_slice(mac1);
}

/// Writes `mac2` into an INIT. A retransmitted INIT differs from the first only here.
pub fn set_init_mac2(m: &mut [u8; INIT_LEN], mac2: &[u8; TAG_LEN]) {
    m[1384..1400].copy_from_slice(mac2);
}

/// Payload 1, the 64 bytes sealed at the end of INIT (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payload1 {
    /// The sender's roster epoch.
    pub roster_epoch: u64,
    /// The first 8 bytes of the sender's roster head.
    pub roster_head: [u8; 8],
    /// The pair key the initiator wants used; zeros if none.
    pub pair_key_id: [u8; 8],
    /// How many lanes the initiator offers, 1 to 8.
    pub lanes_offered: u8,
    /// Whether this is a join.
    pub join: bool,
    /// The invite, in a join; zeros otherwise.
    pub invite_id: [u8; 8],
}

impl Payload1 {
    /// Encodes the payload.
    pub fn encode(&self) -> [u8; PAYLOAD1_LEN] {
        let mut p = [0u8; PAYLOAD1_LEN];
        p[0..8].copy_from_slice(&self.roster_epoch.to_le_bytes());
        p[8..16].copy_from_slice(&self.roster_head);
        p[16..24].copy_from_slice(&self.pair_key_id);
        p[24] = self.lanes_offered;
        p[25] = u8::from(self.join);
        p[26..34].copy_from_slice(&self.invite_id);
        p
    }

    /// Decodes the payload: `lanes_offered` in 1..=8, no flag bit but bit 0, and the
    /// 30 reserved bytes zero (§4.1 step 5).
    pub fn decode(p: &[u8; PAYLOAD1_LEN]) -> Result<Self, WireError> {
        let lanes_offered = p[24];
        if !(1..=8).contains(&lanes_offered) {
            return Err(WireError::Value);
        }
        if p[25] & !1 != 0 || !all_zero(&p[34..64]) {
            return Err(WireError::Reserved);
        }
        Ok(Payload1 {
            roster_epoch: rd_u64(p, 0),
            roster_head: rd(p, 8),
            pair_key_id: rd(p, 16),
            lanes_offered,
            join: p[25] & 1 == 1,
            invite_id: rd(p, 26),
        })
    }
}

// ---------------------------------------------------------------------------
// RESP (§4.2)
// ---------------------------------------------------------------------------

/// A parsed RESP (§4.2, and §4.3 step 1).
#[derive(Clone, Copy, Debug)]
pub struct Resp<'a> {
    bytes: &'a [u8; RESP_LEN],
    suite: Suite,
}

impl<'a> Resp<'a> {
    /// Parses a RESP: exact length, type, version, a known suite, no flag bit other
    /// than bit 0, and `mac2` zeros.
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        let bytes = exact::<RESP_LEN>(b)?;
        if bytes[0] != PacketType::Resp as u8 {
            return Err(WireError::Type);
        }
        if bytes[1] != VERSION {
            return Err(WireError::Version);
        }
        let suite = Suite::from_byte(bytes[2])?;
        if bytes[3] & !1 != 0 || !all_zero(&bytes[1356..1372]) {
            return Err(WireError::Reserved);
        }
        Ok(Resp { bytes, suite })
    }

    /// The whole message.
    pub fn as_bytes(&self) -> &'a [u8; RESP_LEN] {
        self.bytes
    }

    /// The suite; the initiator requires it to equal its INIT's.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Whether the session will be restricted (§8.5).
    pub fn restricted(&self) -> bool {
        self.bytes[3] & 1 == 1
    }

    /// The responder's index for the session.
    pub fn sender_index(&self) -> u32 {
        rd_u32(self.bytes, 4)
    }

    /// The INIT's `sender_index`.
    pub fn receiver_index(&self) -> u32 {
        rd_u32(self.bytes, 8)
    }

    /// Bytes 0..12, mixed into the transcript.
    pub fn header(&self) -> &'a [u8] {
        &self.bytes[0..12]
    }

    /// The responder's ephemeral X25519 public key.
    pub fn e_r(&self) -> [u8; 32] {
        rd(self.bytes, 12)
    }

    /// The sealed ML-KEM ciphertext, 1088 + 16 bytes.
    pub fn sealed_ct(&self) -> &'a [u8] {
        &self.bytes[44..1148]
    }

    /// The sealed payload 2, 24 + 16 bytes.
    pub fn sealed_payload2(&self) -> &'a [u8] {
        &self.bytes[1148..1188]
    }

    /// The biscuit, opaque to the initiator.
    pub fn biscuit(&self) -> &'a [u8] {
        &self.bytes[1188..1340]
    }

    /// What `mac1` covers: bytes 0..1340.
    pub fn mac1_input(&self) -> &'a [u8] {
        &self.bytes[0..1340]
    }

    /// `mac1`, keyed by a secret of the two ends.
    pub fn mac1(&self) -> [u8; TAG_LEN] {
        rd(self.bytes, 1340)
    }
}

/// The parts of a RESP that its builder supplies. `mac1` starts as zeros and is set
/// with [`set_resp_mac1`]; `mac2` is always zeros.
#[derive(Clone, Copy, Debug)]
pub struct RespParts<'a> {
    /// The suite, equal to the INIT's.
    pub suite: Suite,
    /// Whether the session is restricted.
    pub restricted: bool,
    /// The responder's index.
    pub sender_index: u32,
    /// The INIT's `sender_index`.
    pub receiver_index: u32,
    /// The ephemeral X25519 public key.
    pub e_r: &'a [u8; 32],
    /// The sealed ML-KEM ciphertext.
    pub sealed_ct: &'a [u8; 1104],
    /// The sealed payload 2.
    pub sealed_payload2: &'a [u8; 40],
    /// The biscuit.
    pub biscuit: &'a [u8; BISCUIT_LEN],
}

/// Writes the first twelve bytes of a RESP, which are mixed into the transcript.
pub fn resp_header(
    suite: Suite,
    restricted: bool,
    sender_index: u32,
    receiver_index: u32,
) -> [u8; 12] {
    let mut h = [0u8; 12];
    h[0] = PacketType::Resp as u8;
    h[1] = VERSION;
    h[2] = suite.byte();
    h[3] = u8::from(restricted);
    h[4..8].copy_from_slice(&sender_index.to_le_bytes());
    h[8..12].copy_from_slice(&receiver_index.to_le_bytes());
    h
}

/// Builds a RESP with `mac1` zero.
pub fn build_resp(p: &RespParts<'_>) -> [u8; RESP_LEN] {
    let mut m = [0u8; RESP_LEN];
    m[0..12].copy_from_slice(&resp_header(
        p.suite,
        p.restricted,
        p.sender_index,
        p.receiver_index,
    ));
    m[12..44].copy_from_slice(p.e_r);
    m[44..1148].copy_from_slice(p.sealed_ct);
    m[1148..1188].copy_from_slice(p.sealed_payload2);
    m[1188..1340].copy_from_slice(p.biscuit);
    m
}

/// Writes `mac1` into a RESP.
pub fn set_resp_mac1(m: &mut [u8; RESP_LEN], mac1: &[u8; TAG_LEN]) {
    m[1340..1356].copy_from_slice(mac1);
}

/// Payload 2, the 24 bytes sealed in RESP (§4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payload2 {
    /// The responder's roster epoch.
    pub roster_epoch: u64,
    /// The first 8 bytes of the responder's roster head.
    pub roster_head: [u8; 8],
    /// How many lanes the session has, 1 to `lanes_offered`.
    pub lanes_agreed: u8,
}

impl Payload2 {
    /// Encodes the payload.
    pub fn encode(&self) -> [u8; PAYLOAD2_LEN] {
        let mut p = [0u8; PAYLOAD2_LEN];
        p[0..8].copy_from_slice(&self.roster_epoch.to_le_bytes());
        p[8..16].copy_from_slice(&self.roster_head);
        p[16] = self.lanes_agreed;
        p
    }

    /// Decodes the payload: `lanes_agreed` in 1..=`lanes_offered`, and the 7 reserved
    /// bytes zero (§4.3 step 7).
    pub fn decode(p: &[u8; PAYLOAD2_LEN], lanes_offered: u8) -> Result<Self, WireError> {
        let lanes_agreed = p[16];
        if lanes_agreed == 0 || lanes_agreed > lanes_offered {
            return Err(WireError::Value);
        }
        if !all_zero(&p[17..24]) {
            return Err(WireError::Reserved);
        }
        Ok(Payload2 {
            roster_epoch: rd_u64(p, 0),
            roster_head: rd(p, 8),
            lanes_agreed,
        })
    }
}

// ---------------------------------------------------------------------------
// The biscuit (§4.4)
// ---------------------------------------------------------------------------

/// Who a biscuit's handshake was with (§4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PrincipalKind {
    /// A member or a hub; the principal is its `peer_id`.
    Member = 0,
    /// A join; the principal is the invite id followed by 8 zero bytes.
    Join = 1,
}

/// The biscuit's 128-byte plaintext: the responder's handshake state, sealed and
/// handed to the initiator so that the responder keeps nothing (§4.4).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BiscuitPlain {
    /// Member or join.
    pub kind: PrincipalKind,
    /// Whether the session is restricted.
    pub restricted: bool,
    /// `flags` bit 1 (§4.4, draft 42): the INIT was addressed to the responder's
    /// previous static key (§2).
    pub previous_static: bool,
    /// `flags` bit 2 (§4.4, draft 101): the INIT was addressed to a static key the
    /// responder had submitted and not yet applied (§2). Never set with bit 1: an INIT
    /// is addressed to one key.
    pub submitted_static: bool,
    /// `flags` bit 3 (§4.4, draft 106): the INIT's payload 1 showed a `roster_epoch`
    /// above this machine's own when the RESP was made. It is how the responder, which
    /// keeps nothing else of the INIT, knows at the CONF that it answered while behind
    /// on the roster (§8.4).
    pub behind_on_roster: bool,
    /// The handshake's suite.
    pub suite: Suite,
    /// The lanes agreed.
    pub lanes: u8,
    /// The INIT's `sender_index`.
    pub index_i: u32,
    /// The principal.
    pub principal: [u8; 16],
    /// The pair key used as the `psk`; zeros if restricted or a join.
    pub pair_key_id: [u8; 8],
    /// The initiator's static key, as decrypted from INIT.
    pub s_i: [u8; 32],
    /// The chaining key after payload 2 was sealed.
    pub ck: [u8; 32],
    /// The transcript hash after payload 2 was sealed, before the biscuit is mixed.
    pub h: [u8; 32],
}

impl fmt::Debug for BiscuitPlain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `ck` is a secret: it is never printed.
        f.debug_struct("BiscuitPlain")
            .field("kind", &self.kind)
            .field("restricted", &self.restricted)
            .field("previous_static", &self.previous_static)
            .field("submitted_static", &self.submitted_static)
            .field("behind_on_roster", &self.behind_on_roster)
            .field("suite", &self.suite)
            .field("lanes", &self.lanes)
            .field("index_i", &self.index_i)
            .finish_non_exhaustive()
    }
}

impl BiscuitPlain {
    /// Encodes the plaintext.
    pub fn encode(&self) -> [u8; BISCUIT_PLAIN_LEN] {
        let mut p = [0u8; BISCUIT_PLAIN_LEN];
        p[0] = self.kind as u8;
        p[1] = u8::from(self.restricted)
            | (u8::from(self.previous_static) << 1)
            | (u8::from(self.submitted_static) << 2)
            | (u8::from(self.behind_on_roster) << 3);
        p[2] = self.suite.byte();
        p[3] = self.lanes;
        p[4..8].copy_from_slice(&self.index_i.to_le_bytes());
        p[8..24].copy_from_slice(&self.principal);
        p[24..32].copy_from_slice(&self.pair_key_id);
        p[32..64].copy_from_slice(&self.s_i);
        p[64..96].copy_from_slice(&self.ck);
        p[96..128].copy_from_slice(&self.h);
        p
    }

    /// Decodes a plaintext that the responder's own key has just opened.
    pub fn decode(p: &[u8; BISCUIT_PLAIN_LEN]) -> Result<Self, WireError> {
        let kind = match p[0] {
            0 => PrincipalKind::Member,
            1 => PrincipalKind::Join,
            _ => return Err(WireError::Value),
        };
        // Bits 1 and 2 name the one key the INIT was addressed to: never both.
        if p[1] & !15 != 0 || p[1] & 6 == 6 {
            return Err(WireError::Reserved);
        }
        let suite = Suite::from_byte(p[2])?;
        let lanes = p[3];
        if !(1..=8).contains(&lanes) {
            return Err(WireError::Value);
        }
        Ok(BiscuitPlain {
            kind,
            restricted: p[1] & 1 == 1,
            previous_static: p[1] & 2 == 2,
            submitted_static: p[1] & 4 == 4,
            behind_on_roster: p[1] & 8 == 8,
            suite,
            lanes,
            index_i: rd_u32(p, 4),
            principal: rd(p, 8),
            pair_key_id: rd(p, 24),
            s_i: rd(p, 32),
            ck: rd(p, 64),
            h: rd(p, 96),
        })
    }
}

/// Reads the clear `biscuit_no` at the front of a biscuit.
pub fn biscuit_no(biscuit: &[u8; BISCUIT_LEN]) -> u64 {
    rd_u64(biscuit, 0)
}

// ---------------------------------------------------------------------------
// CONF (§4.5)
// ---------------------------------------------------------------------------

/// A parsed CONF (§4.5 step 1).
#[derive(Clone, Copy, Debug)]
pub struct Conf<'a> {
    bytes: &'a [u8; CONF_LEN],
    suite: Suite,
}

impl<'a> Conf<'a> {
    /// Parses a CONF: exact length, type, a known suite, lane 0, phase 0, counter 0.
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        let bytes = exact::<CONF_LEN>(b)?;
        if bytes[0] != PacketType::Conf as u8 {
            return Err(WireError::Type);
        }
        let suite = Suite::from_byte(bytes[1])?;
        if bytes[2] != 0 || bytes[3] != 0 || rd_u64(bytes, 8) != 0 {
            return Err(WireError::Value);
        }
        Ok(Conf { bytes, suite })
    }

    /// The whole message.
    pub fn as_bytes(&self) -> &'a [u8; CONF_LEN] {
        self.bytes
    }

    /// The suite, which the biscuit's must equal.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The RESP's `sender_index`: the index the session will have at the responder.
    pub fn receiver_index(&self) -> u32 {
        rd_u32(self.bytes, 4)
    }

    /// The biscuit.
    pub fn biscuit(&self) -> [u8; BISCUIT_LEN] {
        rd(self.bytes, 16)
    }

    /// The associated data of CONF's tag: bytes 0..168.
    pub fn aad(&self) -> &'a [u8] {
        &self.bytes[0..168]
    }

    /// The tag of an empty plaintext under lane 0's initiator key, counter 0.
    pub fn tag(&self) -> [u8; TAG_LEN] {
        rd(self.bytes, 168)
    }
}

/// Builds a CONF with a zero tag, to be set with [`set_conf_tag`] once it has been
/// computed over bytes 0..168.
pub fn build_conf(
    suite: Suite,
    receiver_index: u32,
    biscuit: &[u8; BISCUIT_LEN],
) -> [u8; CONF_LEN] {
    let mut m = [0u8; CONF_LEN];
    m[0] = PacketType::Conf as u8;
    m[1] = suite.byte();
    m[4..8].copy_from_slice(&receiver_index.to_le_bytes());
    m[16..168].copy_from_slice(biscuit);
    m
}

/// Writes the tag into a CONF.
pub fn set_conf_tag(m: &mut [u8; CONF_LEN], tag: &[u8; TAG_LEN]) {
    m[168..184].copy_from_slice(tag);
}

// ---------------------------------------------------------------------------
// Cookie reply (§4.6) and cookie request (§4.7)
// ---------------------------------------------------------------------------

/// A parsed cookie reply (§4.6).
#[derive(Clone, Copy, Debug)]
pub struct CookieReply<'a> {
    bytes: &'a [u8; COOKIE_REPLY_LEN],
}

impl<'a> CookieReply<'a> {
    /// Parses a cookie reply: exact length, type, three reserved bytes zero.
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        let bytes = exact::<COOKIE_REPLY_LEN>(b)?;
        if bytes[0] != PacketType::CookieReply as u8 {
            return Err(WireError::Type);
        }
        if !all_zero(&bytes[1..4]) {
            return Err(WireError::Reserved);
        }
        Ok(CookieReply { bytes })
    }

    /// The `sender_index` of the message this answers.
    pub fn receiver_index(&self) -> u32 {
        rd_u32(self.bytes, 4)
    }

    /// The random 24-byte nonce of the seal.
    pub fn nonce(&self) -> [u8; 24] {
        rd(self.bytes, 8)
    }

    /// The sealed cookie, 16 + 16 bytes.
    pub fn sealed_cookie(&self) -> [u8; 32] {
        rd(self.bytes, 32)
    }
}

/// Builds a cookie reply.
pub fn build_cookie_reply(
    receiver_index: u32,
    nonce: &[u8; 24],
    sealed_cookie: &[u8; 32],
) -> [u8; COOKIE_REPLY_LEN] {
    let mut m = [0u8; COOKIE_REPLY_LEN];
    m[0] = PacketType::CookieReply as u8;
    m[4..8].copy_from_slice(&receiver_index.to_le_bytes());
    m[8..32].copy_from_slice(nonce);
    m[32..64].copy_from_slice(sealed_cookie);
    m
}

/// A parsed cookie request (§4.7).
#[derive(Clone, Copy, Debug)]
pub struct CookieRequest<'a> {
    bytes: &'a [u8; COOKIE_REQUEST_LEN],
}

impl<'a> CookieRequest<'a> {
    /// Parses a cookie request: exact length, type, version, and every reserved byte
    /// zero.
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        let bytes = exact::<COOKIE_REQUEST_LEN>(b)?;
        if bytes[0] != PacketType::CookieRequest as u8 {
            return Err(WireError::Type);
        }
        if bytes[1] != VERSION {
            return Err(WireError::Version);
        }
        if !all_zero(&bytes[2..4]) || !all_zero(&bytes[8..48]) {
            return Err(WireError::Reserved);
        }
        Ok(CookieRequest { bytes })
    }

    /// The handshake's `sender_index`.
    pub fn sender_index(&self) -> u32 {
        rd_u32(self.bytes, 4)
    }

    /// What `mac1` covers: bytes 0..48.
    pub fn mac1_input(&self) -> &'a [u8] {
        &self.bytes[0..48]
    }

    /// `mac1`, which is also the associated data of the reply's seal.
    pub fn mac1(&self) -> [u8; TAG_LEN] {
        rd(self.bytes, 48)
    }
}

/// Builds a cookie request with `mac1` zero, to be set with
/// [`set_cookie_request_mac1`].
pub fn build_cookie_request(sender_index: u32) -> [u8; COOKIE_REQUEST_LEN] {
    let mut m = [0u8; COOKIE_REQUEST_LEN];
    m[0] = PacketType::CookieRequest as u8;
    m[1] = VERSION;
    m[4..8].copy_from_slice(&sender_index.to_le_bytes());
    m
}

/// Writes `mac1` into a cookie request.
pub fn set_cookie_request_mac1(m: &mut [u8; COOKIE_REQUEST_LEN], mac1: &[u8; TAG_LEN]) {
    m[48..64].copy_from_slice(mac1);
}

// ---------------------------------------------------------------------------
// Fragments (§4.8)
// ---------------------------------------------------------------------------

/// Which handshake message a fragment is a slice of (§4.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FragmentOf {
    /// A slice of an INIT.
    Init = 0x01,
    /// A slice of a RESP.
    Resp = 0x02,
}

impl FragmentOf {
    /// The length of the whole message.
    pub fn message_len(self) -> usize {
        match self {
            FragmentOf::Init => INIT_LEN,
            FragmentOf::Resp => RESP_LEN,
        }
    }
}

/// The byte range of the whole message that fragment `index` of `total` carries.
///
/// `total` is 2, 3 or 4 and `index` is below it; anything else is refused.
pub fn fragment_range(
    of: FragmentOf,
    total: u8,
    index: u8,
) -> Result<core::ops::Range<usize>, WireError> {
    if !(2..=4).contains(&total) || index >= total {
        return Err(WireError::Value);
    }
    let len = of.message_len();
    let chunk = len.div_ceil(usize::from(total));
    let start = usize::from(index) * chunk;
    let end = core::cmp::min(len, start + chunk);
    Ok(start..end)
}

/// A parsed handshake fragment (§4.8): header checks and the exact length.
#[derive(Clone, Copy, Debug)]
pub struct Fragment<'a> {
    bytes: &'a [u8],
    of: FragmentOf,
    index: u8,
    total: u8,
}

impl<'a> Fragment<'a> {
    /// Parses a fragment. Its length must be exactly the one its `msg`, `total` and
    /// `index` give.
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        if b.len() < FRAGMENT_HEADER_LEN + TAG_LEN {
            return Err(WireError::Length);
        }
        if b[0] != PacketType::Fragment as u8 {
            return Err(WireError::Type);
        }
        if b[1] != VERSION {
            return Err(WireError::Version);
        }
        let of = match b[2] {
            0x01 => FragmentOf::Init,
            0x02 => FragmentOf::Resp,
            _ => return Err(WireError::Value),
        };
        let index = b[3] >> 4;
        let total = b[3] & 0x0f;
        let range = fragment_range(of, total, index)?;
        if b.len() != FRAGMENT_HEADER_LEN + range.len() + TAG_LEN {
            return Err(WireError::Length);
        }
        Ok(Fragment {
            bytes: b,
            of,
            index,
            total,
        })
    }

    /// Which message this is a slice of.
    pub fn of(&self) -> FragmentOf {
        self.of
    }

    /// This fragment's position, from 0.
    pub fn index(&self) -> u8 {
        self.index
    }

    /// How many fragments the message was cut into: 2, 3 or 4.
    pub fn total(&self) -> u8 {
        self.total
    }

    /// The initiator's `sender_index`.
    pub fn frag_id(&self) -> u32 {
        rd_u32(self.bytes, 4)
    }

    /// For an INIT, the transmission number; for a RESP, its `sender_index`.
    pub fn msg_id(&self) -> u32 {
        rd_u32(self.bytes, 8)
    }

    /// The slice of the whole message.
    pub fn data(&self) -> &'a [u8] {
        &self.bytes[FRAGMENT_HEADER_LEN..self.bytes.len() - TAG_LEN]
    }

    /// What `fmac` covers: everything before it.
    pub fn fmac_input(&self) -> &'a [u8] {
        &self.bytes[..self.bytes.len() - TAG_LEN]
    }

    /// `fmac`.
    pub fn fmac(&self) -> [u8; TAG_LEN] {
        rd(self.bytes, self.bytes.len() - TAG_LEN)
    }
}

/// Builds fragment `index` of `total` of a whole message, with `fmac` zero. The MAC
/// is computed over everything before the last 16 bytes and written there by the
/// caller.
///
/// `message` must be exactly as long as `of` says, else the call is refused.
pub fn build_fragment(
    of: FragmentOf,
    total: u8,
    index: u8,
    frag_id: u32,
    msg_id: u32,
    message: &[u8],
) -> Result<Vec<u8>, WireError> {
    if message.len() != of.message_len() {
        return Err(WireError::Length);
    }
    let range = fragment_range(of, total, index)?;
    let mut out = Vec::with_capacity(FRAGMENT_HEADER_LEN + range.len() + TAG_LEN);
    out.push(PacketType::Fragment as u8);
    out.push(VERSION);
    out.push(of as u8);
    out.push(index * 16 + total);
    out.extend_from_slice(&frag_id.to_le_bytes());
    out.extend_from_slice(&msg_id.to_le_bytes());
    out.extend_from_slice(&message[range]);
    out.extend_from_slice(&[0u8; TAG_LEN]);
    Ok(out)
}

// ---------------------------------------------------------------------------
// The transport packet (§6)
// ---------------------------------------------------------------------------

/// The class of a transport packet (§6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    /// An IP packet, or a control frame, a probe or an empty packet.
    Ip = 0,
    /// A stream packet. Version 1 drops these.
    Stream = 1,
    /// A latency-critical IP packet.
    LatencyCritical = 2,
    /// Reserved. Version 1 drops these.
    Reserved = 3,
}

/// The clear 16-byte header of a transport packet (§6). It is also the associated
/// data of the packet's seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportHeader {
    /// The class.
    pub class: Class,
    /// Whether the plaintext is a path probe.
    pub probe: bool,
    /// The lane.
    pub lane: u8,
    /// The key phase of this lane and direction, modulo 256.
    pub phase: u8,
    /// The receiver's index for the session.
    pub receiver_index: u32,
    /// The packet's counter on its lane and direction.
    pub counter: u64,
}

impl TransportHeader {
    /// Encodes the header.
    pub fn encode(&self) -> [u8; TRANSPORT_HEADER_LEN] {
        let mut h = [0u8; TRANSPORT_HEADER_LEN];
        h[0] = PacketType::Transport as u8;
        h[1] = (self.class as u8) | (u8::from(self.probe) << 2);
        h[2] = self.lane;
        h[3] = self.phase;
        h[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        h[8..16].copy_from_slice(&self.counter.to_le_bytes());
        h
    }
}

/// A parsed transport packet (§6): the header, and the sealed bytes after it.
#[derive(Clone, Copy, Debug)]
pub struct Transport<'a> {
    /// The header.
    pub header: TransportHeader,
    /// Bytes 0..16 as they are on the wire: the seal's associated data.
    pub aad: &'a [u8],
    /// The sealed plaintext with its tag: a multiple of 16 bytes, at least 16.
    pub sealed: &'a [u8],
}

impl<'a> Transport<'a> {
    /// Parses a transport packet: type, no reserved flag bit, and a sealed part that
    /// is a tag plus a whole number of 16-byte blocks.
    ///
    /// Whether the lane is below the session's count is the session's check, made
    /// before decryption (§6).
    pub fn parse(b: &'a [u8]) -> Result<Self, WireError> {
        if b.len() < TRANSPORT_HEADER_LEN + TAG_LEN
            || !(b.len() - TRANSPORT_HEADER_LEN).is_multiple_of(16)
        {
            return Err(WireError::Length);
        }
        if b[0] != PacketType::Transport as u8 {
            return Err(WireError::Type);
        }
        if b[1] & !0b0000_0111 != 0 {
            return Err(WireError::Reserved);
        }
        let class = match b[1] & 0b11 {
            0 => Class::Ip,
            1 => Class::Stream,
            2 => Class::LatencyCritical,
            _ => Class::Reserved,
        };
        let header = TransportHeader {
            class,
            probe: b[1] & 0b100 != 0,
            lane: b[2],
            phase: b[3],
            receiver_index: rd_u32(b, 4),
            counter: rd_u64(b, 8),
        };
        Ok(Transport {
            header,
            aad: &b[..TRANSPORT_HEADER_LEN],
            sealed: &b[TRANSPORT_HEADER_LEN..],
        })
    }
}

/// How many bytes an inner packet of `len` bytes occupies as plaintext: `len` rounded
/// up to a multiple of 16 (§6).
pub fn padded_len(len: usize) -> usize {
    len.div_ceil(16) * 16
}

// ---------------------------------------------------------------------------
// The control-frame container (§8.1)
// ---------------------------------------------------------------------------

/// One segment of a control message: the plaintext of a class 0 packet on lane 0
/// that begins with the control marker (§8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlFrame<'a> {
    /// The frame type.
    pub ctype: u8,
    /// The message number, per session and direction.
    pub msg_no: u16,
    /// This segment's position, from 0.
    pub seg_index: u16,
    /// How many segments the message has, 1 to 256.
    pub seg_total: u16,
    /// This segment's part of the body.
    pub body: &'a [u8],
}

/// Whether a plaintext is a control frame: it begins with the marker.
///
/// An IP packet begins with 4 or 6 in its top four bits, so it never does.
pub fn is_control_frame(plaintext: &[u8]) -> bool {
    plaintext.len() >= CONTROL_MARKER.len() && plaintext[..CONTROL_MARKER.len()] == CONTROL_MARKER
}

impl<'a> ControlFrame<'a> {
    /// Parses a control frame from a decrypted plaintext.
    ///
    /// The reserved byte must be zero, `seg_total` must be 1 to 256 with `seg_index`
    /// below it, `len` must fit, and everything after the body must be zero padding
    /// of less than one block.
    pub fn parse(p: &'a [u8]) -> Result<Self, WireError> {
        if p.len() < CONTROL_HEADER_LEN {
            return Err(WireError::Length);
        }
        if p[..4] != CONTROL_MARKER {
            return Err(WireError::Type);
        }
        if p[5] != 0 {
            return Err(WireError::Reserved);
        }
        let seg_index = rd_u16(p, 8);
        let seg_total = rd_u16(p, 10);
        if !(1..=256).contains(&seg_total) || seg_index >= seg_total {
            return Err(WireError::Value);
        }
        let len = usize::from(rd_u16(p, 12));
        let end = CONTROL_HEADER_LEN + len;
        if end > p.len() || p.len() - end >= 16 {
            return Err(WireError::Length);
        }
        if !all_zero(&p[end..]) {
            return Err(WireError::Reserved);
        }
        Ok(ControlFrame {
            ctype: p[4],
            msg_no: rd_u16(p, 6),
            seg_index,
            seg_total,
            body: &p[CONTROL_HEADER_LEN..end],
        })
    }

    /// Encodes the frame as a plaintext, padded with zeros to a multiple of 16 bytes.
    ///
    /// Refused if the body is longer than 65,535 bytes or the segment numbers are out
    /// of range.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let len = u16::try_from(self.body.len()).map_err(|_| WireError::Length)?;
        if !(1..=256).contains(&self.seg_total) || self.seg_index >= self.seg_total {
            return Err(WireError::Value);
        }
        let total = padded_len(CONTROL_HEADER_LEN + self.body.len());
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&CONTROL_MARKER);
        out.push(self.ctype);
        out.push(0);
        out.extend_from_slice(&self.msg_no.to_le_bytes());
        out.extend_from_slice(&self.seg_index.to_le_bytes());
        out.extend_from_slice(&self.seg_total.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(self.body);
        out.resize(total, 0);
        Ok(out)
    }
}
