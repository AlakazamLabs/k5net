//! What the state-machine targets share: two machines with fixed keys, entropy that is a
//! counter, a few source addresses, and the fix-ups that put a right MAC on mutated bytes.

use k5p::endpoint::{Config, Endpoint, Entropy, Identity, Member};
use k5p::exchange::ExchangeRandom;
use k5p::handshake::{InitRandom, RespRandom};
use k5p::keys::{self, Secret};
use k5p::responder::{Gate, ResponderRandom, Source};
use k5p::wire::{COOKIE_REQUEST_LEN, INIT_LEN, TAG_LEN};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

/// The provider every target uses.
pub const P: RustCrypto = RustCrypto;
/// The network id of the two machines.
pub const NETWORK: [u8; 32] = [0x09; 32];
/// The cookie key every endpoint here starts with (its entropy's first rotation).
pub const RK: [u8; 32] = [0x13; 32];

/// One machine's fixed keys.
pub struct Who {
    /// Its `peer_id`.
    pub peer_id: [u8; 16],
    /// Its static X25519 secret.
    pub secret: [u8; 32],
    /// The seed of its static ML-KEM key.
    pub kem_seed: [u8; 64],
}

/// Machine A (`true`) or B.
pub fn who(a: bool) -> Who {
    if a {
        Who {
            peer_id: [0x78; 16],
            secret: [0x01; 32],
            kem_seed: [0x06; 64],
        }
    } else {
        Who {
            peer_id: [0x73; 16],
            secret: [0x02; 32],
            kem_seed: [0x07; 64],
        }
    }
}

/// A machine's roster record.
pub fn member(w: &Who) -> Member {
    Member::new(
        w.peer_id,
        P.dh_public(&w.secret),
        Box::new(P.kem_keygen(&w.kem_seed).ek),
    )
}

/// Entropy that never runs out: every value is different, none is random, and the same
/// calls in the same order give the same values. `salt` keeps two machines apart.
pub struct Counting {
    n: u32,
    salt: u8,
}

impl Counting {
    /// Entropy for one machine.
    pub fn new(salt: u8) -> Self {
        Counting { n: 0, salt }
    }

    fn bytes<const N: usize>(&mut self, tag: u8) -> [u8; N] {
        self.n += 1;
        let mut out = [tag ^ self.salt; N];
        // Not in the first or last byte: X25519 clamps bits of both, and two secrets
        // that differ only there are one key (the real gate then sees an ephemeral
        // key used twice, and drops the second INIT, as it should).
        out[4..8].copy_from_slice(&self.n.to_le_bytes());
        out
    }
}

impl Entropy for Counting {
    fn init(&mut self) -> InitRandom {
        let e_i = Zeroizing::new(self.bytes(0xE1));
        let kem_seed = Zeroizing::new(self.bytes(0xE2));
        InitRandom {
            sender_index: 0x1000_0000 + (u32::from(self.salt) << 16) + self.n,
            e_i,
            kem_seed,
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        let e_r = Zeroizing::new(self.bytes(0xE3));
        let kem_randomness = Zeroizing::new(self.bytes(0xE4));
        ResponderRandom {
            resp: RespRandom {
                sender_index: 0x2000_0000 + (u32::from(self.salt) << 16) + self.n,
                e_r,
                kem_randomness,
            },
            cookie_nonce: self.bytes(0xE5),
        }
    }

    fn exchange(&mut self) -> ExchangeRandom {
        let xid = self.bytes(0xE6);
        ExchangeRandom {
            xid,
            kem_randomness: Zeroizing::new(self.bytes(0xE7)),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (Zeroizing::new([0x12; 32]), Zeroizing::new(RK))
    }

    fn jitter(&mut self) -> u8 {
        0
    }
}

/// An endpoint for one machine, with the roster's epoch and head set.
pub fn endpoint<G: Gate>(w: &Who, hub: bool, gate: G, entropy: &mut dyn Entropy) -> Endpoint<G> {
    let me = Identity {
        peer_id: w.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(w.secret),
        kem: P.kem_keygen(&w.kem_seed),
        hub,
    };
    let mut e = Endpoint::new(&P, me, Config::default(), gate, entropy, 0);
    e.set_roster(7, [0x1A; 8]);
    e
}

/// One of four source addresses, two in each of two /24s, each with its own port.
pub fn source(n: u8) -> Source {
    let n = n & 3;
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[198, 18, n >> 1, 1 + (n & 1)]);
    Source {
        addr,
        port: 4000 + u16::from(n),
    }
}

fn mac(key: &[u8], bytes: &[u8]) -> [u8; TAG_LEN] {
    P.mac(key, &[bytes]).expect("a MAC key of a valid length")
}

/// Puts a right `mac1` on an INIT or a cookie request for the responder whose static
/// key is `s_r`. Anything else is left as it is.
pub fn fix_mac1(pkt: &mut [u8], s_r: &[u8; 32]) {
    let key = keys::mac1_key(&P, s_r);
    if pkt.len() == INIT_LEN && pkt[0] == 0x01 {
        let m = mac(&key, &pkt[..INIT_LEN - 2 * TAG_LEN]);
        pkt[INIT_LEN - 2 * TAG_LEN..INIT_LEN - TAG_LEN].copy_from_slice(&m);
    } else if pkt.len() == COOKIE_REQUEST_LEN && pkt[0] == 0x07 {
        let m = mac(&key, &pkt[..COOKIE_REQUEST_LEN - TAG_LEN]);
        pkt[COOKIE_REQUEST_LEN - TAG_LEN..].copy_from_slice(&m);
    }
}

/// The cookie of a source under the starting cookie key.
pub fn cookie_of(src: &Source) -> [u8; 16] {
    keys::cookie(&P, &RK, &src.addr, src.port).expect("a cookie")
}

/// Puts a right `mac2` on an INIT from `src` (valid until the responder's cookie key
/// has been rotated twice).
pub fn fix_mac2(pkt: &mut [u8], src: &Source) {
    if pkt.len() == INIT_LEN && pkt[0] == 0x01 {
        let m = mac(&cookie_of(src), &pkt[..INIT_LEN - TAG_LEN]);
        pkt[INIT_LEN - TAG_LEN..].copy_from_slice(&m);
    }
}

/// Puts a right `fmac` on an INIT fragment from `src`.
pub fn fix_fmac(pkt: &mut [u8], src: &Source) {
    if pkt.len() > 12 + TAG_LEN && pkt[0] == 0x05 {
        let at = pkt.len() - TAG_LEN;
        let m = mac(&cookie_of(src), &pkt[..at]);
        pkt[at..].copy_from_slice(&m);
    }
}

/// One record of a script: a flags byte, a length (two bytes, little-endian), the bytes.
pub fn record(flags: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![flags, bytes.len() as u8, (bytes.len() >> 8) as u8];
    out.extend_from_slice(bytes);
    out
}

/// Takes the next record of a script: its flags and its bytes (at most `max` of them).
pub fn next_record<'a>(rest: &mut &'a [u8], max: usize) -> Option<(u8, &'a [u8])> {
    let (head, tail) = (rest.get(..3)?, &rest[3..]);
    let len = usize::from(u16::from_le_bytes([head[1], head[2]]))
        .min(tail.len())
        .min(max);
    let (bytes, tail) = tail.split_at(len);
    *rest = tail;
    Some((head[0], bytes))
}
