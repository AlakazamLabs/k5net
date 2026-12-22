//! The initiator on a path marked small, against the reference's record
//! (`spec/vectors/v06-v18-fragments.json`, "§9.1 timers on a small path"), and the two
//! negative vectors about RESP fragments (N20e, N21).

mod common;

use common::{Json, same, vector};
use k5p::gate::*;
use k5p::handshake::*;
use k5p::initiator::*;
use k5p::keys::Secret;
use k5p::responder::*;
use k5p::wire::*;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];
const S_I: [u8; 32] = [0x01; 32];
const S_R: [u8; 32] = [0x02; 32];

fn source() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    Source { addr, port: 51820 }
}

struct Roster {
    peer: [u8; 16],
}

impl Directory for Roster {
    fn lists(&self, _suite: Suite) -> bool {
        true
    }

    fn member(&self, s_i: &[u8; 32], _source: &Source) -> Option<([u8; 16], Admit)> {
        (s_i == &P.dh_public(&S_I)).then_some((self.peer, Admit::Yes))
    }

    fn pair_key(&self, _peer: &[u8; 16], _id: &[u8; 8]) -> Option<Secret> {
        None
    }

    fn invite(&self, _invite_id: &[u8; 8], _s_i: &[u8; 32]) -> Option<Secret> {
        None
    }

    fn bind_invite(&mut self, _invite_id: &[u8; 8], _s_i: &[u8; 32]) {}

    fn lanes(&self, _principal: &[u8; 16], offered: u8) -> u8 {
        offered.min(2)
    }

    fn roster(&self) -> (u64, [u8; 8]) {
        (7, [0x1A; 8])
    }
}

fn roster() -> Roster {
    let ids = vector("v01-restricted");
    Roster {
        peer: ids
            .get("identities")
            .get("initiator")
            .get("peer_id")
            .array(),
    }
}

fn responder() -> Responder {
    Responder::new(
        NETWORK,
        StaticKey::new(&P, Zeroizing::new(S_R)),
        Zeroizing::new([0x12; 32]),
        Zeroizing::new([0x13; 32]),
        0,
    )
}

fn random(index: [u8; 4]) -> ResponderRandom {
    ResponderRandom {
        resp: RespRandom {
            sender_index: u32::from_le_bytes(index),
            e_r: Zeroizing::new([0x04; 32]),
            kem_randomness: Zeroizing::new([0x08; 32]),
        },
        cookie_nonce: [0x14; 24],
    }
}

const INDEX_R: [u8; 4] = [0x0E, 0x0F, 0x10, 0x11];

/// V1's inputs, suite 2.
fn start_params() -> Start {
    Start {
        suite: Suite::ChaChaPoly,
        network_id: NETWORK,
        s_i: Zeroizing::new(S_I),
        payload1: Payload1 {
            roster_epoch: 7,
            roster_head: [0x1A; 8],
            pair_key_id: [0; 8],
            lanes_offered: 2,
            join: false,
            invite_id: [0; 8],
        },
        random: InitRandom {
            sender_index: u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D]),
            e_i: Zeroizing::new([0x03; 32]),
            kem_seed: Zeroizing::new([0x05; 64]),
        },
    }
}

fn cookie_reply_to(request: &[u8]) -> [u8; COOKIE_REPLY_LEN] {
    responder()
        .on_cookie_request(&P, &Arrival::new(request, source(), 0), &[0x14; 24])
        .expect("a cookie request is always answered")
}

/// Replays one of the reference's timelines on `m`, whose handshake starts at `t0`, and
/// compares every datagram sent with the reference's.
fn follow(m: &mut Initiator, record: &Json, t0: u64) {
    let sent = record.get("sent").list();
    let mut last_request: Option<Vec<u8>> = None;
    let mut at = 0;
    while at < sent.len() {
        let t = sent[at].get("t").text();
        let event = sent[at].get("event").text();
        let mut want = Vec::new();
        while at < sent.len()
            && sent[at].get("t").text() == t
            && sent[at].get("event").text() == event
        {
            want.push(&sent[at]);
            at += 1;
        }
        let seconds: f64 = t.parse().expect("a time in seconds");
        let now = t0 + (seconds * 1000.0).round() as u64;
        let step = match event {
            "start" => m.start(&P, start_params(), now).expect("starts"),
            "cookie reply" => {
                let request = last_request
                    .as_ref()
                    .expect("a cookie request was sent before its reply");
                m.on_cookie_reply(&P, &cookie_reply_to(request), now)
                    .expect("the reply opens")
            }
            _ => m.on_timer(&P, now, 0).expect("the timer runs"),
        };
        assert_eq!(
            step.send.len(),
            want.len(),
            "at {t} s ({event}): how many datagrams"
        );
        for (got, want) in step.send.iter().zip(&want) {
            let what = format!("at {t} s ({event}): {}", want.get("what").text());
            assert_eq!(got.len() as u64, want.get("length").number(), "{what}");
            same(&what, got, want.get("packet"));
            if got.len() == COOKIE_REQUEST_LEN {
                last_request = Some(got.clone());
            }
        }
    }
    let largest = record.get("largest packet sent").number();
    assert!(
        largest < 1400,
        "no 1400-byte datagram is ever sent on a path marked small"
    );
}

fn timelines() -> Json {
    vector("v06-v18-fragments")
        .get("suite 2")
        .get("§9.1 timers on a small path (draft 18)")
        .clone()
}

#[test]
fn the_small_path_timeline_with_no_cookie_held() {
    let mut m = Initiator::new(P.dh_public(&S_R));
    m.set_small_path(NO_TARGET, true, 0);
    follow(&mut m, timelines().get("no cookie held"), 0);
}

#[test]
fn the_small_path_timeline_with_a_cookie_held() {
    let mut m = Initiator::new(P.dh_public(&S_R));
    // A first handshake that gets its cookie and completes: the cookie it learned is
    // still held when the next one starts. (A handshake that went as fragments and was
    // given up no longer leaves one: §4.6, draft 48.)
    let real = resp_fragments(&sent_as_fragments(&mut m), INDEX_R);
    for (n, fragment) in real.iter().enumerate() {
        m.on_resp_fragment(&P, fragment, &InitiatorPsk::None, 20 + n as u64)
            .expect("the RESP's fragments");
    }
    assert_eq!(m.state(), State::AwaitAck);
    assert!(m.established());
    assert_eq!(m.state(), State::Idle);
    let t0 = 10_000;
    assert!(m.holds_cookie(t0), "the cookie is still alive");
    follow(&mut m, timelines().get("cookie held"), t0);
}

/// N58 (b) (§4.6, §9.1, draft 48), at the initiator: no session; a cookie held from a
/// responder that has since restarted; a path marked small. The INIT goes as fragments
/// under the old cookie at 0 s, 1 s and 3 s, and the new process drops every one with no
/// answer; at the give-up the cookie is forgotten, and the next attempt is a cookie
/// request, which the new process answers; the fragments under ITS cookie pass.
#[test]
fn n58_b_a_fragmented_attempt_that_is_given_up_forgets_the_cookie() {
    let mut m = Initiator::new(P.dh_public(&S_R));
    let real = resp_fragments(&sent_as_fragments(&mut m), INDEX_R);
    for (n, fragment) in real.iter().enumerate() {
        m.on_resp_fragment(&P, fragment, &InitiatorPsk::None, 20 + n as u64)
            .expect("the RESP's fragments");
    }
    assert!(m.established());
    // 30 s on the responder is a new process: the same static key, another `rk`.
    let mut restarted = Responder::new(
        NETWORK,
        StaticKey::new(&P, Zeroizing::new(S_R)),
        Zeroizing::new([0x72; 32]),
        Zeroizing::new([0x73; 32]),
        30_000,
    );
    let t0 = 30_000;
    assert!(m.holds_cookie(t0));
    let given = |r: &mut Responder, fragments: &[Vec<u8>], now: u64| -> usize {
        let mut answered = 0;
        for f in fragments {
            answered += r
                .on_init_fragment(
                    &P,
                    &Arrival::new(f, source(), now),
                    random(INDEX_R),
                    &roster(),
                    &mut OpenGate,
                )
                .map_or(0, |out| out.len());
        }
        answered
    };
    let mut sent = m.start(&P, start_params(), t0).expect("starts").send;
    let mut transmissions = Vec::new();
    let gave_up_at = loop {
        if !sent.is_empty() {
            assert!(
                sent.iter().all(|d| d[0] == 0x05),
                "fragments and nothing else"
            );
            let now = t0 + [0, 1_000, 3_000][transmissions.len()];
            assert_eq!(
                given(&mut restarted, &sent, now),
                0,
                "dropped with no answer"
            );
            transmissions.push(sent.len());
        }
        let now = m.next_deadline().expect("a handshake that waits");
        let step = m.on_timer(&P, now, 0).expect("the timer runs");
        if matches!(step.event, Event::GaveUp) {
            break now;
        }
        sent = step.send;
    };
    assert_eq!(transmissions, [2, 2, 4], "at 0 s, 1 s and 3 s");
    assert_eq!(gave_up_at, t0 + 5_000);
    assert!(!m.holds_cookie(gave_up_at), "forgotten at the give-up");
    // The next attempt, when the back-off's wait ends: a cookie request and nothing else.
    let again = m.not_before().max(gave_up_at);
    let mut sent = m.start(&P, start_params(), again).expect("starts").send;
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0][0], sent[0].len()), (0x07, COOKIE_REQUEST_LEN));
    let reply = restarted
        .on_cookie_request(
            &P,
            &Arrival::new(&sent.remove(0), source(), again),
            &[0x14; 24],
        )
        .expect("a cookie request is always answered");
    let fragments = m.on_cookie_reply(&P, &reply, again).expect("it opens").send;
    assert_eq!(fragments.len(), 2);
    assert_eq!(
        given(&mut restarted, &fragments, again),
        2,
        "under the new cookie the INIT is answered: the RESP, as two fragments"
    );
}

/// A direct address of the responder, as a handshake target (IPv4-mapped).
const DIRECT: Source = Source {
    addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7],
    port: 51820,
};

/// A relayed path's name (`k5p-relay-v1.md` §5: `0xFF`, then hashes; port 0), as a
/// handshake target; `n` makes another path's.
fn relayed(n: u8) -> Source {
    let mut addr = [n; 16];
    addr[0] = 0xFF;
    Source { addr, port: 0 }
}

/// Makes a session with handshakes going to `to`, marked small there: the machine then
/// holds `to`'s cookie (received at 10 ms) and its mark.
fn established_at(m: &mut Initiator, to: Source) {
    m.set_target(to);
    let real = resp_fragments(&sent_as_fragments(m), INDEX_R);
    for (n, fragment) in real.iter().enumerate() {
        m.on_resp_fragment(&P, fragment, &InitiatorPsk::None, 20 + n as u64)
            .expect("the RESP's fragments");
    }
    assert!(m.established());
    assert!(m.holds_cookie(1_000) && m.small_path(1_000));
}

/// The same machine with the rule's other trigger, and the address change: forgetting
/// leaves the mark; a change of target forgets neither the cookie nor the mark (§4.6,
/// §4.8: both are kept "for a responder address"). The new address has its own, none
/// here; the old one's are used again when handshakes go back to it.
#[test]
fn forgetting_the_cookies_keeps_the_mark_and_a_new_target_forgets_neither() {
    let mut m = Initiator::new(P.dh_public(&S_R));
    established_at(&mut m, NO_TARGET);
    m.forget_cookies();
    assert!(!m.holds_cookie(1_000) && m.small_path(1_000));
    let sent = m.start(&P, start_params(), 1_000).expect("starts").send;
    assert_eq!((sent.len(), sent[0][0]), (1, 0x07), "a cookie request");
    // Another machine: the target changes while it holds a cookie and the mark.
    let mut m = Initiator::new(P.dh_public(&S_R));
    established_at(&mut m, DIRECT);
    m.set_target(relayed(0x11));
    assert_eq!(m.target(), relayed(0x11));
    assert!(
        !m.holds_cookie(1_000) && !m.small_path(1_000),
        "none of its own"
    );
    let sent = m.start(&P, start_params(), 1_000).expect("starts").send;
    assert_eq!(sent.len(), 1, "the whole INIT");
    assert_eq!((sent[0][0], sent[0].len()), (0x01, 1400));
    // No `mac2`: the last 16 bytes of an INIT are zeros when no cookie is held.
    assert_eq!(sent[0][1400 - 16..], [0u8; 16]);
    // Back to the direct address, within 120 s: its cookie and mark were kept.
    m.admit_revoked();
    m.set_target(DIRECT);
    assert!(
        m.holds_cookie(2_000) && m.small_path(2_000),
        "the direct address's"
    );
    let sent = m.start(&P, start_params(), 2_000).expect("starts").send;
    assert_eq!(
        sent.iter().map(|d| (d[0], d.len())).collect::<Vec<_>>(),
        [(0x05, 728), (0x05, 728)],
        "fragments under the direct address's cookie, with no cookie request"
    );
}

/// §4.6's `DEAD_AFTER` rule with two addresses: every cookie held for the peer's
/// addresses is forgotten, not only the target's; the marks are kept.
#[test]
fn forgetting_the_cookies_forgets_every_addresss() {
    let mut m = Initiator::new(P.dh_public(&S_R));
    established_at(&mut m, relayed(0x11));
    established_at(&mut m, DIRECT);
    m.forget_cookies();
    for to in [DIRECT, relayed(0x11)] {
        m.set_target(to);
        assert!(
            !m.holds_cookie(1_000) && m.small_path(1_000),
            "{to:?}: no cookie, the mark kept"
        );
    }
}

/// §4.6's other rule with two addresses: a handshake whose INIT went as fragments to the
/// direct address and is given up forgets that address's cookie and no other.
#[test]
fn a_given_up_fragmented_handshake_forgets_only_that_addresss_cookie() {
    let mut m = Initiator::new(P.dh_public(&S_R));
    established_at(&mut m, relayed(0x11));
    established_at(&mut m, DIRECT);
    let t0 = 1_000;
    let sent = m.start(&P, start_params(), t0).expect("starts").send;
    assert!(sent.iter().all(|d| d[0] == 0x05), "fragments");
    let gave_up_at = loop {
        let now = m.next_deadline().expect("a handshake that waits");
        let step = m.on_timer(&P, now, 0).expect("the timer runs");
        if matches!(step.event, Event::GaveUp) {
            break now;
        }
    };
    assert_eq!(gave_up_at, t0 + 5_000);
    assert!(
        !m.holds_cookie(gave_up_at),
        "the direct address's forgotten"
    );
    assert!(m.small_path(gave_up_at), "its mark kept");
    m.set_target(relayed(0x11));
    assert!(m.holds_cookie(gave_up_at), "the relayed name's kept");
}

/// The `small_path` mark is for the address it is set for: a mark set for a relayed
/// path's name leaves the INIT to the direct address whole; cleared for one address, it
/// stays for another.
#[test]
fn a_mark_is_for_the_address_it_is_set_for() {
    let mut m = Initiator::new(P.dh_public(&S_R));
    m.set_target(DIRECT);
    m.set_small_path(relayed(0x11), true, 0);
    assert!(!m.small_path(0) && m.small_path_at(&relayed(0x11), 0));
    let sent = m.start(&P, start_params(), 0).expect("starts").send;
    assert_eq!(
        sent.iter().map(|d| (d[0], d.len())).collect::<Vec<_>>(),
        [(0x01, 1400)],
        "the whole INIT, not a cookie request"
    );
    m.set_small_path(DIRECT, true, 0);
    m.set_small_path(relayed(0x11), false, 0);
    assert!(m.small_path(0) && !m.small_path_at(&relayed(0x11), 0));
}

/// The bound and the eviction rule ([`ADDRESSES_MAX`]): with that many addresses held,
/// another one drops the entry written longest ago, never the target's though it is the
/// oldest; writing an entry again makes it the newest.
#[test]
fn the_addresses_kept_are_bounded_and_the_target_is_never_dropped() {
    assert_eq!(ADDRESSES_MAX, 16);
    let mut m = Initiator::new(P.dh_public(&S_R));
    m.set_target(DIRECT);
    m.set_small_path(DIRECT, true, 0);
    let names: Vec<Source> = (1..=ADDRESSES_MAX as u8).map(relayed).collect();
    // DIRECT and 15 names: full.
    for to in &names[..ADDRESSES_MAX - 1] {
        m.set_small_path(*to, true, 0);
    }
    let marked = |m: &Initiator| -> Vec<bool> {
        std::iter::once(DIRECT)
            .chain(names.iter().copied())
            .map(|to| m.small_path_at(&to, 0))
            .collect()
    };
    assert_eq!(marked(&m).iter().filter(|x| **x).count(), ADDRESSES_MAX);
    // Name 1 is written again: now the newest. The 16th name drops name 2, the oldest
    // after the target's.
    m.set_small_path(names[0], true, 0);
    m.set_small_path(names[ADDRESSES_MAX - 1], true, 0);
    let now = marked(&m);
    assert!(now[0], "the target's kept, though written first");
    assert!(now[1], "name 1, written again, kept");
    assert!(!now[2], "name 2 dropped: the oldest but the target's");
    assert_eq!(now.iter().filter(|x| **x).count(), ADDRESSES_MAX, "{now:?}");
}

/// Brings a machine to the point where its INIT has gone as two fragments, and returns
/// those fragments.
fn sent_as_fragments(m: &mut Initiator) -> Vec<Vec<u8>> {
    m.set_small_path(m.target(), true, 0);
    let request = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let fragments = m
        .on_cookie_reply(&P, &cookie_reply_to(&request), 10)
        .expect("the reply opens")
        .send;
    assert_eq!(fragments.len(), 2);
    fragments
}

/// The RESP fragments a fresh responder returns for those INIT fragments.
fn resp_fragments(init_fragments: &[Vec<u8>], index: [u8; 4]) -> Vec<Vec<u8>> {
    let mut r = responder();
    let mut out = Vec::new();
    for f in init_fragments {
        out = r
            .on_init_fragment(
                &P,
                &Arrival::new(f, source(), 10),
                random(index),
                &roster(),
                &mut OpenGate,
            )
            .expect("a fragment that passes");
    }
    assert_eq!(out.len(), init_fragments.len());
    out
}

fn observed(id: &str) -> Json {
    vector("n-negatives")
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == id)
        .unwrap_or_else(|| panic!("no vector {id}"))
        .get("observed")
        .clone()
}

#[test]
fn n20e_a_forged_resp_fragment_is_dropped_and_the_real_resp_still_joins() {
    let mut m = Initiator::new(P.dh_public(&S_R));
    let real = resp_fragments(&sent_as_fragments(&mut m), INDEX_R);
    let forged = observed("N20e").get("forged_fragment").bytes();
    // The forgery has the real ids, the last index and the exact length.
    let f = Fragment::parse(&forged).expect("well formed");
    let r = Fragment::parse(&real[1]).expect("well formed");
    assert_eq!(
        (f.frag_id(), f.msg_id(), f.index(), f.total()),
        (r.frag_id(), r.msg_id(), r.index(), r.total())
    );
    assert_eq!(forged.len(), real[1].len());
    assert!(
        m.on_resp_fragment(&P, &real[0], &InitiatorPsk::None, 20)
            .expect("kept")
            .send
            .is_empty()
    );
    assert_eq!(
        m.on_resp_fragment(&P, &forged, &InitiatorPsk::None, 21)
            .err(),
        Some(Dropped::Crypto)
    );
    assert_eq!(m.state(), State::AwaitResp);
    let step = m
        .on_resp_fragment(&P, &real[1], &InitiatorPsk::None, 22)
        .expect("joined");
    assert!(matches!(step.event, Event::Keyed(_)));
    assert_eq!(m.state(), State::AwaitAck);
}

#[test]
fn n21_fragments_of_two_resps_are_never_joined_with_each_other() {
    // The case is words only: "mixed: not joined" and "first_RESP: joined when its own
    // fragment 1 arrived".
    let o = observed("N21");
    assert_eq!(o.get("mixed").text(), "not joined");
    assert_eq!(
        o.get("first_RESP").text(),
        "joined when its own fragment 1 arrived"
    );
    let mut m = Initiator::new(P.dh_public(&S_R));
    let init_fragments = sent_as_fragments(&mut m);
    // Two RESPs for the one INIT: their msg_ids, the responder's indexes, differ.
    let first = resp_fragments(&init_fragments, INDEX_R);
    let second = resp_fragments(&init_fragments, [0x51, 0x52, 0x53, 0x54]);
    assert!(
        m.on_resp_fragment(&P, &first[0], &InitiatorPsk::None, 20)
            .expect("kept")
            .send
            .is_empty()
    );
    let mixed = m
        .on_resp_fragment(&P, &second[1], &InitiatorPsk::None, 21)
        .expect("kept");
    assert!(mixed.send.is_empty());
    assert!(matches!(mixed.event, Event::None));
    assert_eq!(
        m.state(),
        State::AwaitResp,
        "fragment 0 of one and fragment 1 of the other don't join"
    );
    let step = m
        .on_resp_fragment(&P, &first[1], &InitiatorPsk::None, 22)
        .expect("joined");
    assert!(
        matches!(step.event, Event::Keyed(_)),
        "the first RESP joins when its own fragment arrives"
    );
}

/// The budgets the vectors record for the peer: everything, its /24, its /32, its
/// verified bucket and its unverified bucket.
fn budgets(g: &RealGate, now: u64) -> (f64, f64, f64, f64, f64) {
    let peer = roster().peer;
    let levels = g.source().tokens(&source().addr, now);
    (
        levels[0].expect("everything"),
        levels[2].expect("the /24"),
        levels[3].expect("the /32"),
        g.verified_tokens(&peer, &source().addr, now),
        g.unverified_tokens(&peer, now),
    )
}

fn recorded(v: &Json, key: &str) -> (f64, f64, f64, f64, f64) {
    let b = v.get(key);
    let f = |k: &str| b.get(k).text().parse::<f64>().expect("a number");
    (
        f("all"),
        f("v4/24"),
        f("v4/32"),
        f("verified"),
        f("unverified"),
    )
}

/// N20b and N20d (`n-negatives`, words and counted numbers): "recorded fragments (of a
/// joined INIT and of an unfinished one) replayed from the peer's forged address, 30
/// times; then the peer resends the INIT, whose RESP was lost, with the next
/// transmission number". Every replay is dropped by the seen-set (§4.8 step 3), opens
/// no entry and spends no budget; the resend is joined and answered as a repeat, with
/// nothing charged; the handshake completes.
///
/// The record has no instants. Here: the first transmission's first fragment alone
/// arrives (the unfinished one); the second transmission arrives whole and its RESP is
/// lost; the three recorded fragments are replayed 30 times each; the third
/// transmission arrives whole.
#[test]
fn n20b_n20d_replayed_fragments_open_no_entry_and_charge_no_budget() {
    let o = observed("N20b, N20d");
    assert_eq!(o.get("replays_dropped_at").list()[0].text(), "4.8/3");
    let mut r = responder();
    let mut g = RealGate::new();
    let mut m = Initiator::new(P.dh_public(&S_R));
    let give = |r: &mut Responder, g: &mut RealGate, fragment: &[u8], now: u64| {
        r.on_init_fragment(
            &P,
            &Arrival::new(fragment, source(), now),
            random(INDEX_R),
            &roster(),
            g,
        )
    };
    // Transmission 0: only its first fragment arrives. An entry is open, unfinished.
    let first = sent_as_fragments(&mut m);
    assert!(
        give(&mut r, &mut g, &first[0], 10)
            .expect("kept")
            .is_empty()
    );
    // Transmission 1, at the initiator's own deadline: joined and answered. Its RESP
    // is lost.
    let d1 = m.next_deadline().expect("it waits for the RESP");
    let second = m.on_timer(&P, d1, 0).expect("the timer runs").send;
    assert_eq!(second.len(), 2, "the INIT again, as two fragments");
    assert_ne!(second, first, "the next transmission number");
    assert!(
        give(&mut r, &mut g, &second[0], d1)
            .expect("kept")
            .is_empty()
    );
    let lost = give(&mut r, &mut g, &second[1], d1).expect("joined and answered");
    assert_eq!(lost.len(), 2, "the RESP, as two fragments");
    // The replays, from the peer's own address (forged): all three recorded fragments,
    // 30 times.
    // The record's budgets (verified 4.5 of 5) are those a tenth of a second after the one
    // INIT was answered (one token taken, five a second back); the replays are given at
    // that instant. The record itself names no instant.
    let t = d1 + 100;
    let before = budgets(&g, t);
    let entries = r.fragment_entries();
    let mut replays = 0;
    for _ in 0..30 {
        for fragment in [&first[0], &second[0], &second[1]] {
            assert_eq!(
                give(&mut r, &mut g, fragment, t).err(),
                Some(Dropped::Rule),
                "the seen-set drops a fragment it has seen"
            );
            replays += 1;
        }
    }
    assert_eq!(replays, o.get("replays").number());
    assert_eq!(
        r.fragment_entries() - entries,
        usize::try_from(o.get("entries_opened").number()).expect("small")
    );
    assert_eq!(budgets(&g, t), before, "no budget is spent on a replay");
    assert_eq!(before, recorded(&o, "budgets_before"));
    assert_eq!(budgets(&g, t), recorded(&o, "budgets_after"));
    // Transmission 2: joined, and answered as a repeat of an INIT it has answered:
    // nothing is charged for it (the budgets as they stand at that instant, read before
    // and after).
    let d2 = m.next_deadline().expect("it still waits");
    let third = m.on_timer(&P, d2, 0).expect("the timer runs").send;
    assert_eq!(
        third.len(),
        4,
        "the second resend goes as four fragments (§4.8: `total = 4` at 3 s)"
    );
    let untouched = budgets(&g, d2);
    for fragment in &third[..3] {
        assert!(give(&mut r, &mut g, fragment, d2).expect("kept").is_empty());
    }
    let resp = give(&mut r, &mut g, &third[3], d2).expect("joined and answered");
    assert_eq!(resp.len(), 4, "the RESP with the same total");
    assert_eq!(budgets(&g, d2), untouched, "a repeat: nothing charged");
    // The handshake completes.
    for fragment in &resp[..3] {
        assert!(
            m.on_resp_fragment(&P, fragment, &InitiatorPsk::None, d2 + 1)
                .expect("kept")
                .send
                .is_empty()
        );
    }
    let step = m
        .on_resp_fragment(&P, &resp[3], &InitiatorPsk::None, d2 + 2)
        .expect("joined");
    assert!(matches!(step.event, Event::Keyed(_)));
    assert_eq!(m.state(), State::AwaitAck);
}

/// N20c (`n-negatives`, words only: its observation is "real_handshake: completes"):
/// "64 sources in 16 /24s of 198.18.0.0/15 each holding an entry open at one fragment a
/// second; then a real small-path handshake". Each source holds a cookie for its own
/// address (anyone may ask for one), so its fragments pass §4.8 step 2 and each opens an
/// entry: four to a /24, 64 in all, and again a second later with the next transmission
/// number. With all of them open, the real peer's INIT is joined from its two fragments
/// and answered, and its handshake completes.
#[test]
fn n20c_sixty_four_sources_holding_entries_open_do_not_stop_a_real_handshake() {
    assert_eq!(
        observed("N20c").get("real_handshake").text(),
        "completes",
        "N20c's record has moved"
    );
    let mut r = responder();
    let mut g = RealGate::new();
    let from = |net: u8, host: u8| {
        let mut s = source();
        s.addr[12..].copy_from_slice(&[198, 18, net, host]);
        s.port = 40_000;
        s
    };
    let sources: Vec<Source> = (0..16u8)
        .flat_map(|net| (1..=4u8).map(move |host| (net, host)))
        .map(|(net, host)| from(net, host))
        .collect();
    assert_eq!(sources.len(), 64);
    // Each source starts a handshake on a small path and gets its own cookie.
    let mut machines: Vec<Initiator> = Vec::new();
    for s in &sources {
        let mut m = Initiator::new(P.dh_public(&S_R));
        m.set_small_path(NO_TARGET, true, 0);
        let request = m
            .start(&P, start_params(), 0)
            .expect("starts")
            .send
            .remove(0);
        let reply = r
            .on_cookie_request(&P, &Arrival::new(&request, *s, 0), &[0x14; 24])
            .expect("a cookie request is always answered");
        let fragments = m.on_cookie_reply(&P, &reply, 10).expect("opens").send;
        assert_eq!(fragments.len(), 2);
        // Only the first fragment is sent: the entry stays open, unfinished.
        let got = r
            .on_init_fragment(
                &P,
                &Arrival::new(&fragments[0], *s, 10),
                random(INDEX_R),
                &roster(),
                &mut g,
            )
            .expect("kept");
        assert!(got.is_empty());
        machines.push(m);
    }
    assert_eq!(r.fragment_entries(), 64, "one entry a source");
    // A second later each sends the first fragment of its next transmission.
    let mut second_round = 0;
    for (m, s) in machines.iter_mut().zip(&sources) {
        let at = m.next_deadline().expect("it waits");
        let fragments = m.on_timer(&P, at, 0).expect("the timer runs").send;
        let got = r
            .on_init_fragment(
                &P,
                &Arrival::new(&fragments[0], *s, at),
                random(INDEX_R),
                &roster(),
                &mut g,
            )
            .expect("kept");
        assert!(got.is_empty());
        second_round = at;
    }
    assert!(
        r.fragment_entries() >= 64,
        "every source holds an entry open: {}",
        r.fragment_entries()
    );
    // The real peer, at that moment: a small-path handshake from its own address.
    let t = second_round + 1;
    let mut m = Initiator::new(P.dh_public(&S_R));
    m.set_small_path(NO_TARGET, true, t);
    let request = m
        .start(&P, start_params(), t)
        .expect("starts")
        .send
        .remove(0);
    let reply = r
        .on_cookie_request(&P, &Arrival::new(&request, source(), t), &[0x14; 24])
        .expect("a cookie request is always answered");
    let fragments = m.on_cookie_reply(&P, &reply, t + 1).expect("opens").send;
    assert_eq!(fragments.len(), 2);
    let mut give = |fragment: &[u8]| {
        r.on_init_fragment(
            &P,
            &Arrival::new(fragment, source(), t + 2),
            random(INDEX_R),
            &roster(),
            &mut g,
        )
    };
    assert!(give(&fragments[0]).expect("kept").is_empty());
    let resp = give(&fragments[1]).expect("joined and answered");
    assert_eq!(resp.len(), 2, "the RESP, as two fragments");
    assert!(
        m.on_resp_fragment(&P, &resp[0], &InitiatorPsk::None, t + 3)
            .expect("kept")
            .send
            .is_empty()
    );
    let step = m
        .on_resp_fragment(&P, &resp[1], &InitiatorPsk::None, t + 4)
        .expect("joined");
    assert!(matches!(step.event, Event::Keyed(_)));
    assert_eq!(m.state(), State::AwaitAck);
}
