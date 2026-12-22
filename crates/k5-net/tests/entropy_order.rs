//! **K5P §10 (drafts 70 and 71, N73): the daemon's randomness is read in the order the
//! specification gives.** The daemon's `OsEntropy` is [`Drawn`] over the kernel; here
//! the same [`Drawn`] reads through a source that counts each read (and passes the
//! kernel's bytes on, but for an index it is told to give), between real k5-p endpoints:
//!
//! - an INIT: its index (4 bytes), then its ephemeral values (96: `e_i` and the ML-KEM
//!   seed), each its own read;
//! - an INIT whose first index is in use: 4, 4, then 96;
//! - a RESP whose first index is in use: 4, 4, then 64 (`e_r` and the encapsulation's
//!   randomness): nothing of the RESP is read before an unused index has come;
//! - a cookie reply: its nonce alone (24);
//! - and the start: the biscuit key and the cookie key, 32 and 32.
//!
//! k5-p's bundled answers (`Entropy::init_index` and the others by default) read the
//! ephemeral values together with the index, before it is known unused, which N73
//! forbids: `scripts/mutate-job91.sh` puts them back and this test fails.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use k5net_daemon::random::{Drawn, OsRandom, Source as RandomSource};
use k5p::endpoint::{Config, Endpoint, Identity, Member, Output, To};
use k5p::exchange::KeyStore;
use k5p::responder::{After, Before, Gate, InitFacts, OpenGate, Source};
use k5p::session::Slot;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];

/// What a machine's source was asked for: each read's size, and each 4-byte read's
/// value (an index), in order; and the indexes it is to give in place of the kernel's.
#[derive(Default)]
struct Book {
    reads: Vec<usize>,
    indexes: Vec<u32>,
    give: VecDeque<u32>,
}

/// The kernel's bytes, each read written in the book.
struct Counted(Rc<RefCell<Book>>);

impl RandomSource for Counted {
    fn read(&mut self, buf: &mut [u8]) {
        OsRandom.read(buf);
        let mut book = self.0.borrow_mut();
        book.reads.push(buf.len());
        if buf.len() == 4 {
            if let Some(v) = book.give.pop_front() {
                buf.copy_from_slice(&v.to_le_bytes());
            }
            let v = u32::from_le_bytes(buf.try_into().expect("4 bytes"));
            book.indexes.push(v);
        }
    }
}

/// B's gate: open, or under load (every INIT answered with a cookie reply).
struct Load(Rc<Cell<bool>>);

impl Gate for Load {
    fn before(&mut self, _facts: &InitFacts, _now_ms: u64) -> Before {
        if self.0.get() {
            Before::CookieReply
        } else {
            Before::Open { repeat: false }
        }
    }

    fn after(
        &mut self,
        _facts: &InitFacts,
        _principal: &[u8; 16],
        _repeat: bool,
        _now_ms: u64,
    ) -> After {
        After::Answer
    }
}

struct Machine<G: Gate> {
    ep: Endpoint<G>,
    entropy: Drawn<Counted>,
    book: Rc<RefCell<Book>>,
    id: [u8; 16],
    source: Source,
}

impl<G: Gate> Machine<G> {
    /// The reads since the book was last taken.
    fn take(&self) -> (Vec<usize>, Vec<u32>) {
        let mut b = self.book.borrow_mut();
        (std::mem::take(&mut b.reads), std::mem::take(&mut b.indexes))
    }

    fn current_index(&self, peer: &[u8; 16]) -> Option<u32> {
        self.ep.session(peer, Slot::Current).map(|(index, _)| index)
    }
}

fn who(n: u8) -> ([u8; 16], [u8; 32], [u8; 64]) {
    ([0xA0 + n; 16], [n; 32], [0x40 + n; 64])
}

fn member(n: u8) -> Member {
    let (id, secret, seed) = who(n);
    Member::new(id, P.dh_public(&secret), Box::new(P.kem_keygen(&seed).ek))
}

fn machine<G: Gate>(n: u8, gate: G, others: &[u8]) -> Machine<G> {
    let (id, secret, seed) = who(n);
    let me = Identity {
        peer_id: id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(secret),
        kem: P.kem_keygen(&seed),
        hub: false,
    };
    let book = Rc::new(RefCell::new(Book::default()));
    let mut entropy = Drawn(Counted(Rc::clone(&book)));
    let mut ep = Endpoint::new(&P, me, Config::default(), gate, &mut entropy, 0);
    ep.set_roster(7, [0x1A; 8]);
    for o in others {
        ep.set_member(member(*o), KeyStore::default());
    }
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[198, 18, 0, n]);
    Machine {
        ep,
        entropy,
        book,
        id,
        source: Source { addr, port: 4000 },
    }
}

/// What `out` sends to machine `to` (by its id, or back to its address).
fn bound_for(out: Output, id: &[u8; 16], source: &Source) -> Vec<Vec<u8>> {
    out.send
        .into_iter()
        .filter(|d| match d.to {
            To::Peer(p) => p == *id,
            To::Source(s) => s == *source,
        })
        .map(|d| d.bytes)
        .collect()
}

/// Every datagram between `x` and `b`, both ways, until neither has more; `to_b` first.
fn deliver(x: &mut Machine<OpenGate>, b: &mut Machine<Load>, to_b: Vec<Vec<u8>>) {
    let mut to_b: VecDeque<Vec<u8>> = to_b.into();
    let mut to_x: VecDeque<Vec<u8>> = VecDeque::new();
    let mut rounds = 0;
    while !to_b.is_empty() || !to_x.is_empty() {
        if let Some(d) = to_b.pop_front() {
            let o = b.ep.datagram_in(&P, &d, x.source, 0, &mut b.entropy);
            to_x.extend(bound_for(o, &x.id, &x.source));
        }
        if let Some(d) = to_x.pop_front() {
            let o = x.ep.datagram_in(&P, &d, b.source, 0, &mut x.entropy);
            to_b.extend(bound_for(o, &b.id, &b.source));
        }
        rounds += 1;
        assert!(rounds < 1_000, "the two endpoints never stop talking");
    }
}

/// `x`'s INIT to B: what `connect` sends.
fn init_of(x: &mut Machine<OpenGate>, b_id: &[u8; 16], b_source: &Source) -> Vec<Vec<u8>> {
    let mut out = Output::default();
    x.ep.connect(&P, b_id, 0, &mut x.entropy, &mut out)
        .expect("a handshake starts");
    let sent = bound_for(out, b_id, b_source);
    assert_eq!(sent.len(), 1, "one whole INIT");
    assert_eq!(sent[0][0], 0x01, "an INIT");
    sent
}

#[test]
fn the_daemon_s_entropy_is_read_in_section_10_s_order() {
    let load = Rc::new(Cell::new(false));
    let mut b = machine(2, Load(Rc::clone(&load)), &[1, 3, 4]);
    let mut a = machine(1, OpenGate, &[2]);
    let mut c = machine(3, OpenGate, &[2]);
    let mut d = machine(4, OpenGate, &[2]);
    for (name, reads) in [
        ("A", a.take().0),
        ("B", b.take().0),
        ("C", c.take().0),
        ("D", d.take().0),
    ] {
        assert_eq!(
            reads,
            [32, 32],
            "{name}'s start: the biscuit key, then the cookie key"
        );
    }
    let (b_id, b_source) = (b.id, b.source);

    // An INIT: its index, then its ephemeral values.
    let init = init_of(&mut a, &b_id, &b_source);
    assert_eq!(
        a.take().0,
        [4, 96],
        "an INIT: the index, then e_i and the ML-KEM seed"
    );

    // Its RESP: an unused index at once, then the RESP's values.
    let o = b.ep.datagram_in(&P, &init[0], a.source, 0, &mut b.entropy);
    assert_eq!(
        b.take().0,
        [4, 64],
        "a RESP: the index, then e_r and the KEM randomness"
    );
    let resp = bound_for(o, &a.id, &a.source);
    assert_eq!(resp.first().map(|r| r[0]), Some(0x02), "a RESP");
    let o = a.ep.datagram_in(&P, &resp[0], b_source, 0, &mut a.entropy);
    deliver(&mut a, &mut b, bound_for(o, &b_id, &b_source));
    let in_use = b
        .current_index(&a.id)
        .expect("B has a session with A: its index is in use at B");

    // A RESP whose first index is in use: drawn again (4 bytes) before anything else.
    // (What B read for the rest of the handshake with A, the pair-key exchange and the
    // session under the new pair key, is not this test's.)
    b.take();
    let init = init_of(&mut c, &b_id, &b_source);
    assert_eq!(c.take().0, [4, 96]);
    b.book.borrow_mut().give.push_back(in_use);
    let o = b.ep.datagram_in(&P, &init[0], c.source, 0, &mut b.entropy);
    let (reads, indexes) = b.take();
    assert_eq!(
        reads,
        [4, 4, 64],
        "a RESP whose first index is in use: the index, the next index, then its values"
    );
    assert_eq!(indexes[0], in_use);
    let resp = bound_for(o, &c.id, &c.source);
    assert_eq!(resp.first().map(|r| r[0]), Some(0x02), "a RESP");
    let o = c.ep.datagram_in(&P, &resp[0], b_source, 0, &mut c.entropy);
    deliver(&mut c, &mut b, bound_for(o, &b_id, &b_source));
    let c_session = b.current_index(&c.id).expect("B has a session with C");
    assert_ne!(
        c_session, in_use,
        "the RESP's session is not under the index in use"
    );

    // An INIT whose first index is in use: B's own, to D.
    b.take();
    let in_use = b.current_index(&a.id).expect("B's session with A");
    b.book.borrow_mut().give.push_back(in_use);
    let mut out = Output::default();
    b.ep.connect(&P, &d.id, 0, &mut b.entropy, &mut out)
        .expect("B starts a handshake with D");
    let (reads, indexes) = b.take();
    assert_eq!(
        reads,
        [4, 4, 96],
        "an INIT whose first index is in use: the index, the next index, then its values"
    );
    assert_eq!(indexes[0], in_use);
    assert_ne!(indexes[1], in_use);

    // A cookie reply: its nonce alone.
    load.set(true);
    let init = init_of(&mut d, &b_id, &b_source);
    assert_eq!(d.take().0, [4, 96]);
    let o = b.ep.datagram_in(&P, &init[0], d.source, 0, &mut b.entropy);
    assert_eq!(
        b.take().0,
        [24],
        "a cookie reply: its nonce, and nothing else"
    );
    let reply = bound_for(o, &d.id, &d.source);
    assert_eq!(reply.first().map(|r| r[0]), Some(0x03), "a cookie reply");
}
