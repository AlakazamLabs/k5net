//! A static-key rotation's 24 hours (K5P §2, draft 42), on the reference's bytes
//! (`spec/vectors/n-rotation-24h.json`). Each case is a fresh responder; `t` = 0 is
//! the instant the rotation took effect there.

mod common;

use common::{Json, same, vector};
use k5p::endpoint::*;
use k5p::exchange::{ExchangeRandom, KeyStore};
use k5p::handshake::{InitRandom, RespRandom};
use k5p::keys::Secret;
use k5p::responder::{OpenGate, ResponderRandom, Source};
use k5p::session::{Kind, REJECT_AFTER_MS, RESTRICTED_AFTER_MS, Slot};
use k5p::wire::Suites;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];

fn source() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    Source { addr, port: 51820 }
}

/// A time of the vector, in seconds with up to three decimals, as milliseconds.
fn ms(t: &Json) -> u64 {
    let text = t.text();
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    let mut part = part.to_string();
    assert!(part.len() <= 3, "a time finer than a millisecond: {text}");
    while part.len() < 3 {
        part.push('0');
    }
    whole.parse::<u64>().expect("seconds") * 1000 + part.parse::<u64>().expect("ms")
}

/// The responder's values of the vectors' first handshake (V1's) for the first INIT a
/// machine answers, and of their second handshake for the next.
#[derive(Default)]
struct Fixed {
    resps: u8,
}

impl Entropy for Fixed {
    fn init(&mut self) -> InitRandom {
        panic!("the responder of these cases starts no handshake")
    }

    fn responder(&mut self) -> ResponderRandom {
        self.resps += 1;
        let (index, e_r, kem) = match self.resps {
            1 => ([0x0E, 0x0F, 0x10, 0x11], 0x04, 0x08),
            2 => ([0x25, 0x26, 0x27, 0x28], 0x1E, 0x20),
            n => panic!("no values for a machine's handshake {n}"),
        };
        ResponderRandom {
            resp: RespRandom {
                sender_index: u32::from_le_bytes(index),
                e_r: Zeroizing::new([e_r; 32]),
                kem_randomness: Zeroizing::new([kem; 32]),
            },
            cookie_nonce: [0x14; 24],
        }
    }

    // R has the smaller `peer_id`, so it is the pair's refresher and begins an
    // exchange when the restricted session exists (§8.4); the vector states the
    // handshake's packets only, so these values are compared with nothing.
    fn exchange(&mut self) -> ExchangeRandom {
        ExchangeRandom {
            xid: [0x15; 8],
            kem_randomness: Zeroizing::new([0x16; 32]),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (Zeroizing::new([0x12; 32]), Zeroizing::new([0x13; 32]))
    }

    fn jitter(&mut self) -> u8 {
        0
    }
}

fn peer_id(name: &str) -> [u8; 16] {
    vector("v01-restricted")
        .get("identities")
        .get(name)
        .get("peer_id")
        .array()
}

/// R, the vectors' responder (static secret 02..., ML-KEM seed 07...), started at `now`.
fn responder_at(now: u64) -> Endpoint<OpenGate> {
    let me = Identity {
        peer_id: peer_id("responder"),
        network_id: NETWORK,
        static_secret: Zeroizing::new([0x02; 32]),
        kem: P.kem_keygen(&[0x07; 64]),
        hub: false,
    };
    let mut e = Endpoint::new(
        &P,
        me,
        Config {
            suites: Suites::TWO,
            ..Config::default()
        },
        OpenGate,
        &mut Fixed::default(),
        now,
    );
    e.set_roster(7, [0x1A; 8]);
    e
}

/// I, the vectors' initiator, with the static secret `secret` (ML-KEM seed 06...).
fn initiator(secret: u8) -> Member {
    Member::new(
        peer_id("initiator"),
        P.dh_public(&[secret; 32]),
        Box::new(P.kem_keygen(&[0x06; 64]).ek),
    )
}

/// Gives the case's INIT and CONF to `r` at their times and holds every verdict the
/// vector states: the RESP and the ACK byte for byte, or nothing at all.
fn run(case: &Json, r: &mut Endpoint<OpenGate>, principal: [u8; 16]) {
    run_with(case, r, principal, &mut Fixed::default());
}

/// The same on a machine that may have answered an INIT before: `fixed` goes on.
fn run_with(case: &Json, r: &mut Endpoint<OpenGate>, principal: [u8; 16], fixed: &mut Fixed) {
    let before = r.indexes();
    let id = case.opt("id").map_or("a case", Json::text).to_string();
    let out = r.datagram_in(
        &P,
        &case.get("INIT").bytes(),
        source(),
        ms(case.get("INIT at t")),
        fixed,
    );
    let verdict = case.get("INIT verdict").text();
    if !verdict.starts_with("answered") {
        assert!(verdict.starts_with("dropped"), "{id}: {verdict}");
        assert!(
            out.send.is_empty(),
            "{id}: an INIT that is dropped gets no answer"
        );
        assert_eq!(r.indexes(), before, "{id}: and leaves no state");
        return;
    }
    assert_eq!(out.send.len(), 1, "{id}: one RESP");
    same(&format!("{id}: RESP"), &out.send[0].bytes, case.get("RESP"));
    let out = r.datagram_in(
        &P,
        &case.get("CONF").bytes(),
        source(),
        ms(case.get("CONF at t")),
        fixed,
    );
    let verdict = case.get("CONF verdict").text();
    if verdict.starts_with("dropped") {
        assert!(
            out.send.is_empty(),
            "{id}: a CONF that is dropped gets no ACK"
        );
        assert!(out.events.is_empty(), "{id}: and makes no session");
        assert_eq!(r.indexes(), before, "{id}: no index is in use");
        return;
    }
    assert!(
        verdict.starts_with("ACK: a restricted session"),
        "{id}: {verdict}"
    );
    assert!(!out.send.is_empty(), "{id}: an ACK");
    same(&format!("{id}: ACK"), &out.send[0].bytes, case.get("ACK"));
    assert!(
        verdict.ends_with(&common::hex(&principal)),
        "{id}: the vector names the principal: {verdict}"
    );
    assert!(
        matches!(
            r.session(&principal, Slot::RestrictedTheirs),
            Some((_, Kind::Restricted))
        ),
        "{id}: a restricted session with that principal"
    );
}

#[test]
fn a_another_machines_old_key_for_its_24_hours() {
    let file = vector("n-rotation-24h");
    let a = file.get("A: another machine rotated");
    same("I's old S", &P.dh_public(&[0x01; 32]), a.get("I's old S"));
    same("I's new S", &P.dh_public(&[0x37; 32]), a.get("I's new S"));
    assert_eq!(a.get("peer_id (both)").array::<16>(), peer_id("initiator"));
    for case in a.get("cases").list() {
        let id = case.get("id").text();
        // R holds I's record; at t = 0 it takes the record with I's new key.
        let mut r = responder_at(0);
        r.set_member(initiator(0x01), KeyStore::default());
        r.set_member(initiator(0x37), KeyStore::default());
        if id == "A5" {
            // R restarts at 1,000 s: a new process, given the roster as it is. It never
            // held the old record.
            r = responder_at(1_000_000);
            r.set_member(initiator(0x37), KeyStore::default());
        }
        run(case, &mut r, peer_id("initiator"));
    }
    assert_eq!(a.get("cases").list().len(), 5, "A1 to A5");
}

#[test]
fn c_a_records_current_key_wins_over_anothers_previous_one() {
    let file = vector("n-rotation-24h");
    let c = file.get("C: the current record wins");
    let y: [u8; 16] = c.get("Y's peer_id").array();
    assert_eq!(c.get("I's peer_id").array::<16>(), peer_id("initiator"));
    let mut r = responder_at(0);
    r.set_member(initiator(0x01), KeyStore::default());
    r.set_member(initiator(0x37), KeyStore::default());
    // Y's current static key is I's old one (its ML-KEM seed is 3B...).
    r.set_member(
        Member::new(
            y,
            P.dh_public(&[0x01; 32]),
            Box::new(P.kem_keygen(&[0x3B; 64]).ek),
        ),
        KeyStore::default(),
    );
    let cases = c.get("cases").list();
    assert_eq!(cases.len(), 1);
    run(&cases[0], &mut r, y);
    // And I's own previous key still names I when no current record has it: section A.
}

/// R as section B has it: I's record (its first key), and R's own rotation to the
/// static secret 29... and the ML-KEM seed 2A..., applied at `t` = 0.
fn rotated_responder() -> Endpoint<OpenGate> {
    let mut r = responder_at(0);
    r.set_member(initiator(0x01), KeyStore::default());
    r.submit_rotation(&P, Zeroizing::new([0x29; 32]), P.kem_keygen(&[0x2A; 64]));
    assert!(r.apply_rotation(8));
    r
}

/// R as section A has it: I rotated to the secret 37..., taken here at `t` = 0.
fn responder_of_a_rotated_peer() -> Endpoint<OpenGate> {
    let mut r = responder_at(0);
    r.set_member(initiator(0x01), KeyStore::default());
    r.set_member(initiator(0x37), KeyStore::default());
    r
}

/// The `flags` byte of the biscuit a CONF carries, opened with the cases' biscuit key.
fn biscuit_flags(conf: &Json) -> u8 {
    let opened = k5p::handshake::open_conf(&P, &[0x12; 32], &conf.bytes()).expect("opens");
    u8::from(opened.biscuit.restricted)
        | (u8::from(opened.biscuit.previous_static) << 1)
        | (u8::from(opened.biscuit.submitted_static) << 2)
}

#[test]
fn b_this_machines_own_old_key_for_its_24_hours() {
    let file = vector("n-rotation-24h");
    let b = file.get("B: the responder's own S rotated");
    same("R's old S", &P.dh_public(&[0x02; 32]), b.get("R's old S"));
    same("R's new S", &P.dh_public(&[0x29; 32]), b.get("R's new S"));
    assert_eq!(b.get("peer_id (both)").array::<16>(), peer_id("responder"));
    let cases = b.get("cases").list();
    assert_eq!(cases.len(), 4, "B1 to B4");
    for case in cases {
        run(case, &mut rotated_responder(), peer_id("initiator"));
    }
    // B1's biscuit says the INIT was addressed to the previous key; B3's does not.
    assert_eq!(biscuit_flags(cases[0].get("CONF")), 0x03);
    assert_eq!(biscuit_flags(cases[2].get("CONF")), 0x01);
}

#[test]
fn n51_the_window_is_half_open() {
    let file = vector("n-rotation-24h");
    let n = file.get("N51");
    let i = peer_id("initiator");
    let at = n.get("old S_r at 86,399.999 s");
    run(at, &mut rotated_responder(), i);
    assert_eq!(
        format!("0x{:02x}", biscuit_flags(at.get("CONF"))),
        at.get("biscuit flags").text()
    );
    run(n.get("old S_r at 86,400 s"), &mut rotated_responder(), i);
    run(
        n.get("old S_i at 86,399.999 s"),
        &mut responder_of_a_rotated_peer(),
        i,
    );
    run(
        n.get("old S_i at 86,400 s"),
        &mut responder_of_a_rotated_peer(),
        i,
    );
}

#[test]
fn n52_a_late_conf_and_a_session_made_with_the_old_key() {
    let file = vector("n-rotation-24h");
    let n = file.get("N52");
    let i = peer_id("initiator");
    run(n.get("the late CONF"), &mut rotated_responder(), i);
    // A session made under the old key at 86,380 s (K5P draft 57) is erased when the
    // key's 24 hours end: there at 86,399.999 s, gone at 86,400 s. It is restricted and
    // R's only session with I, so RESTRICTED_AFTER would end it at 86,425 s, and its
    // REJECT_AFTER at 86,560 s: the key's end comes first.
    let made = n.get("the session made at 86,380 s");
    let mut r = rotated_responder();
    let mut fixed = Fixed::default();
    run_with(made, &mut r, i, &mut fixed);
    assert!(
        n.get("erased at")
            .text()
            .starts_with("86,400 s (not at 86,399.999 s)")
    );
    let ends = n.get("its ends, in order (s)");
    let conf_at = ms(made.get("CONF at t"));
    assert_eq!(ms(ends.get("its old key's 24 hours")), 86_400_000);
    assert_eq!(
        ms(ends.get("RESTRICTED_AFTER (§8.5)")),
        conf_at + RESTRICTED_AFTER_MS
    );
    assert_eq!(ms(ends.get("REJECT_AFTER (§5)")), conf_at + REJECT_AFTER_MS);
    assert!(
        r.next_deadline().is_some_and(|at| at <= 86_400_000),
        "the end of the old key is a deadline: {:?}",
        r.next_deadline()
    );
    r.tick(&P, 86_399_999, &mut fixed);
    assert!(r.session(&i, Slot::RestrictedTheirs).is_some());
    r.tick(&P, 86_400_000, &mut fixed);
    assert!(r.session(&i, Slot::RestrictedTheirs).is_none());
}

#[test]
fn n53_one_previous_key() {
    let file = vector("n-rotation-24h");
    let n = file.get("N53");
    let i = peer_id("initiator");
    assert!(
        n.get("R's second new key")
            .text()
            .starts_with("s the byte 2B repeated, ML-KEM seed 2C")
    );
    assert!(
        n.get("I's second new key")
            .text()
            .starts_with("s the byte 38 repeated")
    );
    // R rotated at 0 s and again at 100 s.
    let twice = || {
        let mut r = rotated_responder();
        r.tick(&P, 100_000, &mut Fixed::default());
        r.submit_rotation(&P, Zeroizing::new([0x2B; 32]), P.kem_keygen(&[0x2C; 64]));
        assert!(r.apply_rotation(9));
        r
    };
    run(n.get("to the oldest S_r"), &mut twice(), i);
    run(
        n.get("to the previous S_r (still within its 24 hours)"),
        &mut twice(),
        i,
    );
    // I rotated at 0 s and again at 100 s.
    let mut r = responder_of_a_rotated_peer();
    r.tick(&P, 100_000, &mut Fixed::default());
    r.set_member(initiator(0x38), KeyStore::default());
    run(n.get("S_i the other machine's oldest key"), &mut r, i);
}

#[test]
fn n54_a_restart_forgets_the_old_key_and_keeps_a_submitted_one() {
    let file = vector("n-rotation-24h");
    let n = file.get("N54");
    let i = peer_id("initiator");
    // Applied at 0 s, restarted at 1,000 s: a new process whose keys are the new ones.
    let me = Identity {
        peer_id: peer_id("responder"),
        network_id: NETWORK,
        static_secret: Zeroizing::new([0x29; 32]),
        kem: P.kem_keygen(&[0x2A; 64]),
        hub: false,
    };
    let config = Config {
        suites: Suites::TWO,
        ..Config::default()
    };
    let mut r = Endpoint::new(&P, me, config, OpenGate, &mut Fixed::default(), 1_000_000);
    r.set_roster(7, [0x1A; 8]);
    r.set_member(initiator(0x01), KeyStore::default());
    run(n.get("applied, restarted: to the old S_r"), &mut r, i);
    // Submitted and restarted before the apply: the new process has the current key
    // and is given the submitted one again. Both are answered, by one machine.
    let mut r = responder_at(10_000);
    r.set_member(initiator(0x01), KeyStore::default());
    r.submit_rotation(&P, Zeroizing::new([0x29; 32]), P.kem_keygen(&[0x2A; 64]));
    let mut fixed = Fixed::default();
    let old = n.get("submitted, restarted before the apply: to the old (current) S_r");
    run_with(old, &mut r, i, &mut fixed);
    assert_eq!(
        biscuit_flags(old.get("CONF")),
        0x01,
        "the current key, not a previous one"
    );
    let new = n.get("submitted, restarted before the apply: to the new (submitted) S_r");
    run_with(new, &mut r, i, &mut fixed);
    assert_eq!(
        biscuit_flags(new.get("CONF")),
        0x05,
        "restricted, and addressed to the submitted key (bit 2, draft 101): not a previous one"
    );
}

/// Entropy for a machine that initiates: every value is different, none is random.
#[derive(Default)]
struct Seq {
    n: u8,
}

impl Seq {
    fn next(&mut self) -> u8 {
        self.n += 1;
        self.n
    }
}

impl Entropy for Seq {
    fn init(&mut self) -> InitRandom {
        let n = self.next();
        InitRandom {
            sender_index: 0x5000_0000 + u32::from(n),
            e_i: Zeroizing::new([0x80 ^ n; 32]),
            kem_seed: Zeroizing::new([0x40 ^ n; 64]),
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        let n = self.next();
        ResponderRandom {
            resp: RespRandom {
                sender_index: 0x6000_0000 + u32::from(n),
                e_r: Zeroizing::new([0xC0 ^ n; 32]),
                kem_randomness: Zeroizing::new([0x20 ^ n; 32]),
            },
            cookie_nonce: [n; 24],
        }
    }

    fn exchange(&mut self) -> ExchangeRandom {
        let n = self.next();
        ExchangeRandom {
            xid: [n; 8],
            kem_randomness: Zeroizing::new([0x10 ^ n; 32]),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (Zeroizing::new([0x12; 32]), Zeroizing::new([0x13; 32]))
    }

    fn jitter(&mut self) -> u8 {
        0
    }
}

/// X, the machine that rotates in the table: the vectors' initiator (static secret
/// 01..., ML-KEM seed 06...), with R as its one peer.
fn rotating_machine() -> Endpoint<OpenGate> {
    let me = Identity {
        peer_id: peer_id("initiator"),
        network_id: NETWORK,
        static_secret: Zeroizing::new([0x01; 32]),
        kem: P.kem_keygen(&[0x06; 64]),
        hub: false,
    };
    let config = Config {
        suites: Suites::TWO,
        ..Config::default()
    };
    let mut x = Endpoint::new(&P, me, config, OpenGate, &mut Seq::default(), 0);
    x.set_roster(9, [0x1A; 8]);
    x.set_member(
        Member::new(
            peer_id("responder"),
            P.dh_public(&[0x02; 32]),
            Box::new(P.kem_keygen(&[0x07; 64]).ek),
        ),
        KeyStore::default(),
    );
    x
}

/// Which of X's static keys an INIT was made with: R, holding X's record with one key
/// only, answers the INIT made with that key and drops the other.
fn key_of(init: &[u8]) -> &'static str {
    let answers = |secret: u8| {
        let mut r = responder_at(0);
        r.set_member(initiator(secret), KeyStore::default());
        !r.datagram_in(&P, init, source(), 0, &mut Fixed::default())
            .send
            .is_empty()
    };
    match (answers(0x01), answers(0x39)) {
        (true, false) => "old",
        (false, true) => "new",
        other => panic!("an INIT made with neither key or both: {other:?}"),
    }
}

/// R's INIT to X at `now`, showing the roster epoch `epoch` in its payload 1: X keeps
/// what the payload showed (and answers; the answer goes nowhere).
fn peer_shows(x: &mut Endpoint<OpenGate>, epoch: u64, now: u64, seq: &mut Seq) {
    let mut r = responder_at(0);
    r.set_roster(epoch, [0x1A; 8]);
    // R knows X by whichever key X answers under; the INIT is addressed to X's
    // current key as R's roster has it, which is X's first key here.
    r.set_member(initiator(0x01), KeyStore::default());
    let mut out = Output::default();
    r.connect(
        &P,
        &peer_id("initiator"),
        now,
        &mut Seq { n: 100 },
        &mut out,
    )
    .expect("R starts");
    let answer = x.datagram_in(&P, &out.send[0].bytes, source(), now, seq);
    assert!(!answer.send.is_empty(), "X answers R's INIT");
}

/// The INIT X sends when it is asked to connect at `now`.
fn init_at(x: &mut Endpoint<OpenGate>, now: u64, seq: &mut Seq) -> Vec<u8> {
    let mut out = Output::default();
    x.connect(&P, &peer_id("responder"), now, seq, &mut out)
        .expect("X starts a handshake");
    assert_eq!(out.send[0].bytes[0], 0x01, "an INIT");
    out.send[0].bytes.clone()
}

#[test]
fn the_key_the_rotated_machine_initiates_with() {
    let file = vector("n-rotation-24h");
    let table = file
        .get("the rotated machine's initiating key")
        .get("table (situation, key)")
        .list();
    let row = |n: usize, situation: &str| -> &str {
        let line = table[n].list();
        assert!(
            line[0].text().starts_with(situation),
            "row {n} is {:?}",
            line[0].text()
        );
        line[1].text()
    };
    assert_eq!(table.len(), 7);
    let new_keys = || (Zeroizing::new([0x39; 32]), P.kem_keygen(&[0x3A; 64]));

    // Row 0: submitted, not applied; the peer at 9: the old key.
    let (mut x, mut seq) = (rotating_machine(), Seq::default());
    let (s, kem) = new_keys();
    x.submit_rotation(&P, s, kem);
    peer_shows(&mut x, 9, 1_000, &mut seq);
    assert_eq!(
        key_of(&init_at(&mut x, 2_000, &mut seq)),
        row(0, "submitted, not applied")
    );

    // Rows 1 to 3: applied at 10 s with the entry at epoch 9.
    let applied = |shows: Option<u64>| {
        let (mut x, mut seq) = (rotating_machine(), Seq::default());
        let (s, kem) = new_keys();
        x.submit_rotation(&P, s, kem);
        if let Some(epoch) = shows {
            peer_shows(&mut x, epoch, 1_000, &mut seq);
        }
        x.tick(&P, 10_000, &mut seq);
        assert!(x.apply_rotation(9));
        (x, seq)
    };
    let (mut x, mut seq) = applied(Some(9));
    assert_eq!(
        key_of(&init_at(&mut x, 11_000, &mut seq)),
        row(1, "applied at 10 s; the peer's last epoch 9")
    );
    let (mut x, mut seq) = applied(Some(8));
    assert_eq!(
        key_of(&init_at(&mut x, 11_000, &mut seq)),
        row(2, "applied; the peer's last epoch 8")
    );
    let (mut x, mut seq) = applied(None);
    assert_eq!(
        key_of(&init_at(&mut x, 11_000, &mut seq)),
        row(3, "applied; no handshake payload")
    );

    // Rows 4 and 5: the peer at 8 never answers. The first attempt is with the old
    // key; when it gives up the next is with the new key, and the one after that with
    // the old key again. The want stands, so the machine goes on by itself.
    let (mut x, mut seq) = applied(Some(8));
    let mut inits: Vec<Vec<u8>> = vec![init_at(&mut x, 11_000, &mut seq)];
    while inits.len() < 3 {
        let at = x.next_deadline().expect("a timer while the want stands");
        assert!(at < 600_000, "three attempts within ten minutes");
        for datagram in x.tick(&P, at, &mut seq).send {
            if datagram.bytes[0] == 0x01 && !inits.contains(&datagram.bytes) {
                inits.push(datagram.bytes);
            }
        }
    }
    assert_eq!(key_of(&inits[0]), "old");
    assert_eq!(
        key_of(&inits[1]),
        row(4, "after a handshake with the OLD key gave up")
    );
    assert_eq!(key_of(&inits[2]), row(5, "the attempt after that"));

    // Row 6: the old key's 24 hours are over; the peer still at 8: the new key.
    let (mut x, mut seq) = applied(Some(8));
    x.tick(&P, 86_410_000, &mut seq);
    assert_eq!(
        key_of(&init_at(&mut x, 86_410_000, &mut seq)),
        row(6, "at 86,410 s")
    );
}

// N55 (no pair-key frame in a session made with a previous static key) is replayed on
// the clock, packet for packet, in `tests/clocked.rs`.

/// `Event::Established` carries the PEER's roster epoch and head (control §4.1 step
/// 1): at the initiator from the RESP's payload 2, at the responder from the INIT's
/// payload 1.
#[test]
fn established_shows_the_peers_roster_epoch_and_head() {
    let (mut x, mut seq) = (rotating_machine(), Seq::default());
    x.set_roster(9, [0x2B; 8]);
    let mut r = responder_at(0);
    r.set_member(initiator(0x01), KeyStore::default());
    let mut fixed = Fixed::default();
    let shown = |events: &[Event]| -> Vec<(u64, [u8; 8])> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Established { roster, .. } => Some(*roster),
                _ => None,
            })
            .collect()
    };
    let init = init_at(&mut x, 1_000, &mut seq);
    let resp = r.datagram_in(&P, &init, source(), 1_000, &mut fixed);
    let conf = x.datagram_in(&P, &resp.send[0].bytes, source(), 1_000, &mut seq);
    let ack = r.datagram_in(&P, &conf.send[0].bytes, source(), 1_000, &mut fixed);
    assert_eq!(
        shown(&ack.events),
        [(9, [0x2B; 8])],
        "the responder: what the INIT's payload 1 showed"
    );
    let done = x.datagram_in(&P, &ack.send[0].bytes, source(), 1_000, &mut seq);
    assert_eq!(
        shown(&done.events),
        [(7, [0x1A; 8])],
        "the initiator: what the RESP's payload 2 showed"
    );
}
