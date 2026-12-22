//! The reference's relay vectors (`spec/vectors/relay-ev`, `relay-en-stepped`,
//! `relay-en-clocked`, from relay draft 7), read byte for byte in the parts this crate
//! decides: the envelope, the frames' bodies, the names (§5), the hub's figure, the hub's
//! forwarding verdicts and its frames, and a member's answers to the frames it is sent.
//! What K5P does with an inner packet (the cookie, the handshake) is k5-p's, read by its
//! own tests; what the daemon does with sockets and paths is the daemon's.
//!
//! The hub here is fed the vectors' fixed randomness (§9): its 4 process bytes `44…`, its
//! counter from `0x44444444`, its ids `42…`, `43…`, `45…`, `46…`, `47…`, `48…`, then
//! `60…` and upward.

mod common;

use std::collections::{HashMap, HashSet};

use common::*;
use k5net_relay::envelope::{self, PathId};
use k5net_relay::frames::{Code, Frame, PeerId, SetNo};
use k5net_relay::hub::{self, Drop, Hub, HubView, Random};
use k5net_relay::member::{Change, Member, MemberView, Stuck};
use k5net_relay::{name, size};
use k5p_crypto::RustCrypto;

const H: PeerId = [0x41; 16];
const C: PeerId = [0x4C; 16];

/// A (the K5P set's initiator) and B (its responder), as EV3's frames name them: B is the
/// peer in A's `RELAY_OPEN`, A the peer in the grant to B.
fn ids() -> (PeerId, PeerId) {
    let ev3 = vector("relay-ev");
    let ev3 = ev3.get("EV3");
    let open = ev3.get("RELAY_OPEN (A to the hub)").get("body").bytes();
    let to_b = ev3.get("RELAY_GRANT (to B: req 0)").get("body").bytes();
    let b: PeerId = open[4..20].try_into().unwrap();
    let a: PeerId = to_b[4..20].try_into().unwrap();
    (a, b)
}

/// §9's fixed randomness.
struct Fixed {
    process: bool,
    next: u8,
}

impl Fixed {
    fn new() -> Fixed {
        Fixed {
            process: false,
            next: 0x42,
        }
    }
}

/// The randomness of the hub that restarts in EN15 and EN31 (§9: it draws `51…` for its
/// `set_no`; the records give its ids `45…` and `46…`).
struct Restarted {
    process: bool,
    next: u8,
}

impl Random for Restarted {
    fn fill(&mut self, buf: &mut [u8]) {
        if !self.process {
            assert_eq!(buf.len(), 4, "the process bytes are drawn first");
            self.process = true;
            buf.fill(0x51);
            return;
        }
        assert_eq!(buf.len(), 8, "a path id");
        buf.fill(self.next);
        self.next += 1;
    }
}

impl Random for Fixed {
    fn fill(&mut self, buf: &mut [u8]) {
        if !self.process {
            assert_eq!(buf.len(), 4, "the process bytes are drawn first");
            self.process = true;
            buf.fill(0x44);
            return;
        }
        assert_eq!(buf.len(), 8, "a path id");
        buf.fill(self.next);
        self.next = match self.next {
            0x43 => 0x45,
            0x48 => 0x60,
            n => n + 1,
        };
    }
}

fn fixed_hub(cfg: hub::Config) -> (Hub, Fixed) {
    let mut rng = Fixed::new();
    let h = Hub::with_first_counter(cfg, &mut rng, 0x4444_4444);
    (h, rng)
}

#[derive(Default)]
struct World {
    admitted: HashSet<PeerId>,
    no_talk: bool,
    lanes: HashMap<PeerId, u8>,
    any: HashSet<PeerId>,
    size: HashMap<PeerId, u16>,
}

impl World {
    fn of(peers: &[PeerId], leg: u16) -> World {
        let mut w = World::default();
        for p in peers {
            w.admitted.insert(*p);
            w.lanes.insert(*p, 4);
            w.any.insert(*p);
            w.size.insert(*p, leg);
        }
        w
    }
}

impl HubView for World {
    fn admitted_member(&self, p: &PeerId) -> bool {
        self.admitted.contains(p)
    }
    fn may_talk(&self, _: &PeerId, _: &PeerId) -> bool {
        !self.no_talk
    }
    fn normal_lanes(&self, p: &PeerId) -> Option<u8> {
        self.lanes.get(p).copied()
    }
    fn any_session(&self, p: &PeerId) -> bool {
        self.any.contains(p)
    }
    fn confirmed_size(&self, p: &PeerId) -> u16 {
        self.size.get(p).copied().unwrap_or(1232)
    }
}

struct Lets(bool);
impl MemberView for Lets {
    fn relayed_ok(&self, _: &PeerId) -> bool {
        self.0
    }
    fn admitted(&self, _: &PeerId) -> bool {
        true
    }
    fn relayed_lease(&self, _: &PeerId) -> bool {
        true
    }
    fn lease_out_only(&self, _: &PeerId) -> bool {
        false
    }
}

/// Relay draft 14's view: an admitted member the rules let it talk to, whose relayed
/// lease is out while `.0` (a grant is then closed and marked).
struct LeaseOut(bool);
impl MemberView for LeaseOut {
    fn relayed_ok(&self, _: &PeerId) -> bool {
        !self.0
    }
    fn admitted(&self, _: &PeerId) -> bool {
        true
    }
    fn relayed_lease(&self, _: &PeerId) -> bool {
        !self.0
    }
    fn lease_out_only(&self, _: &PeerId) -> bool {
        self.0
    }
}

/// Relay draft 16's view at B (EN35 c and d): an admitted member whose relayed lease is out
/// while `out`, and that the rules let it talk to while `talk`. With `talk` it is
/// [`LeaseOut`]`(out)`.
#[derive(Clone, Copy)]
struct Rules16 {
    out: bool,
    talk: bool,
}
impl MemberView for Rules16 {
    fn relayed_ok(&self, _: &PeerId) -> bool {
        !self.out && self.talk
    }
    fn admitted(&self, _: &PeerId) -> bool {
        true
    }
    fn relayed_lease(&self, _: &PeerId) -> bool {
        !self.out
    }
    fn lease_out_only(&self, _: &PeerId) -> bool {
        self.out && self.talk
    }
}

/// What a member does in the step of a change of its state (the daemon's
/// `relay_recheck`): every set naming a peer for which `view` no longer says yes is
/// closed (§7), its wants forgotten (relay draft 22, [`Member::forget_wants`]: a wait of
/// §3 kept), then the marks' step of relay draft 16 ([`Member::lease_back`]).
fn recheck(m: &mut Member, view: &dyn MemberView, ms: u64) -> Vec<(PeerId, Frame)> {
    let mut out = Vec::new();
    for (hub, peer) in m.pairs() {
        if !view.relayed_ok(&peer) {
            out.extend(m.close(&hub, &peer));
        }
    }
    m.forget_wants(view);
    out.extend(m.lease_back(view, 1, ms, &|h| *h == H));
    out
}

fn frame(ctype: u8, body: &[u8]) -> Frame {
    let f = Frame::decode(ctype, body).unwrap_or_else(|e| panic!("{e:?}: {}", hex(body)));
    assert_eq!(
        hex(&f.encode()),
        hex(body),
        "the body read and written again"
    );
    f
}

fn ctype_of(name: &str) -> u8 {
    match name {
        "RELAY_OPEN" => 0x38,
        "RELAY_GRANT" => 0x39,
        "RELAY_REFUSE" => 0x3A,
        "RELAY_CLOSE" => 0x3B,
        "RELAY_SIZE" => 0x3C,
        other => panic!("not a relay frame: {other}"),
    }
}

/// Each frame of `out` to `to`, as hex, in order.
fn bodies_to(out: &[(PeerId, Frame)], to: PeerId) -> Vec<String> {
    out.iter()
        .filter(|(p, _)| *p == to)
        .map(|(_, f)| hex(&f.encode()))
        .collect()
}

fn the_body(j: &Json) -> String {
    j.get("body").text().to_string()
}

/// A text such as "RELAY_CLOSE 73ac…, nothing kept": the hex after the frame's name.
fn hex_in(s: &str) -> String {
    s.split_whitespace()
        .nth(1)
        .unwrap()
        .trim_end_matches(',')
        .to_string()
}

/// A hub with {A, B}'s set opened by A (req 7, `lanes` lanes) at 0, legs at `leg`.
fn hub_with_ab(lanes: u8, leg: u16) -> (Hub, Fixed, World, Vec<(PeerId, Frame)>) {
    let (a, b) = ids();
    let w = World::of(&[a, b, C], leg);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let out = h.frame(
        &a,
        true,
        &Frame::Open {
            req: 7,
            peer: b,
            lanes,
        },
        0,
        &w,
        &mut rng,
    );
    (h, rng, w, out)
}

#[test]
fn ev1_an_enveloped_transport_packet() {
    let (a, b) = ids();
    let v = vector("relay-ev");
    let e = v.get("EV1");
    let inner = e.get("inner (the transport packet as sent direct)").bytes();
    let env = envelope::wrap(PathId([0x42; 8]), &inner);
    same("EV1's envelope", &env, e.get("envelope"));
    assert_eq!(env.len() as u64, e.get("length").number());
    let p = envelope::parse_at_peer(&env).unwrap();
    assert_eq!(hex(&p.path_id.0), e.get("fields").get("path_id").text());
    assert_eq!(p.inner, &inner[..]);
    // Forwarded by the hub, the same bytes, to B, lane 0.
    let (mut h, _, _, _) = hub_with_ab(2, 1472);
    let f = h
        .forward(&env, 1, &mut |p| *p == a, &mut |_| Some(1472))
        .unwrap();
    assert_eq!((f.to, f.lane, f.fragment), (b, 0, false));
}

#[test]
fn ev2_the_handshake_enveloped_and_forwarded() {
    let (a, b) = ids();
    let p = RustCrypto;
    let v = vector("relay-ev");
    let e = v.get("EV2");
    let legs = e.get("hub's confirmed sizes");
    let (to_a, to_b) = (
        legs.get("toward A").number() as u16,
        legs.get("toward B").number() as u16,
    );
    let (mut h, _, _, _) = hub_with_ab(2, to_a.min(to_b));
    for (what, id, from, to) in [
        ("INIT", 0x42, a, b),
        ("RESP", 0x43, b, a),
        ("CONF", 0x42, a, b),
        ("ACK", 0x43, b, a),
    ] {
        let env = e.get(&format!("{what} envelope")).bytes();
        assert_eq!(
            env.len() as u64,
            e.get(&format!("{what} envelope length")).number()
        );
        let parsed = envelope::parse_at_hub(&env).unwrap();
        assert_eq!(parsed.path_id, PathId([id; 8]), "{what}");
        let size = |q: &PeerId| Some(if *q == a { to_a } else { to_b });
        let f = h
            .forward(&env, 1, &mut |q| *q == from, &mut |q| size(q))
            .unwrap_or_else(|d| panic!("{what}: {d:?}"));
        assert_eq!((f.to, f.lane, f.fragment), (to, 0, false), "{what}");
    }
    let named = e
        .get("B's name for A's path (the source K5P keys by)")
        .text();
    let n = name::name(&p, &H, &a, &PathId([0x42; 8]));
    assert_eq!(format!("{} port 0", hex(&n)), named);
}

#[test]
fn ev3_open_grants_size_and_closes() {
    let (a, b) = ids();
    let v = vector("relay-ev");
    let e = v.get("EV3");
    let open = e.get("RELAY_OPEN (A to the hub)");
    assert_eq!(
        frame(0x38, &open.get("body").bytes()),
        Frame::Open {
            req: 7,
            peer: b,
            lanes: 2
        }
    );
    // Made while both legs are at 1232.
    let (mut h, mut rng, mut w, out) = hub_with_ab(2, 1232);
    assert_eq!(
        bodies_to(&out, a),
        vec![the_body(e.get("RELAY_GRANT (to A: req 7)"))]
    );
    assert_eq!(
        bodies_to(&out, b),
        vec![the_body(e.get("RELAY_GRANT (to B: req 0)"))]
    );
    for (k, want) in [
        ("lane 0 A to B", 0x42u8),
        ("lane 0 B to A", 0x43),
        ("lane 1 A to B", 0x45),
        ("lane 1 B to A", 0x46),
    ] {
        assert_eq!(e.get("the ids").get(k).text(), hex(&[want; 8]));
    }
    // Both legs confirm 1472: RELAY_SIZE 1440 to both.
    w.size.insert(a, 1472);
    w.size.insert(b, 1472);
    let out = h.tick(1_000, &w);
    assert_eq!(
        bodies_to(&out, a),
        vec![the_body(e.get("RELAY_SIZE (to A)"))]
    );
    assert_eq!(
        bodies_to(&out, b),
        vec![the_body(e.get("RELAY_SIZE (to B)"))]
    );
    // A closes; the hub tells B.
    let close = frame(
        0x3B,
        &e.get("RELAY_CLOSE (A to the hub)").get("body").bytes(),
    );
    assert_eq!(
        close,
        Frame::Close {
            peer: b,
            set_no: SetNo([0x44; 8])
        }
    );
    let out = h.frame(&a, true, &close, 2_000, &w, &mut rng);
    assert_eq!(
        bodies_to(&out, b),
        vec![the_body(e.get("RELAY_CLOSE (the hub to B)"))]
    );
    assert!(bodies_to(&out, a).is_empty());
    assert_eq!(h.sets(), 0);
}

#[test]
fn ev4_the_names_of_relayed_sources() {
    let (a, b) = ids();
    let p = RustCrypto;
    let v = vector("relay-ev");
    let e = v.get("EV4");
    assert_eq!(e.get("hub peer_id").text(), hex(&H));
    let at_b = name::name(&p, &H, &a, &PathId([0x42; 8]));
    same("the name at B", &at_b, e.get("at B").get("addr"));
    assert_eq!(e.get("at B").get("port").number(), 0);
    let at_a = name::name(&p, &H, &b, &PathId([0x42; 8]));
    same("the name at A", &at_a, e.get("at A").get("addr"));
    let lane1 = name::name(&p, &H, &a, &PathId([0x45; 8]));
    same(
        "lane 1's path of the pair at B",
        &lane1,
        e.get("lane 1's path of the pair, at B"),
    );
    assert_eq!(lane1[..8], at_b[..8], "one pair, one /64");
    let other = name::name(&p, &H, &[0x4D; 16], &PathId([0x47; 8]));
    same(
        "another peer's path at B",
        &other,
        e.get("another peer's path, at B"),
    );
}

#[test]
fn ev5_a_second_open_from_the_other_peer() {
    let (a, b) = ids();
    let v = vector("relay-ev");
    let e = v.get("EV5");
    let (mut h, mut rng, w, _) = hub_with_ab(2, 1472);
    let open = frame(
        0x38,
        &e.get("RELAY_OPEN (B to the hub)").get("body").bytes(),
    );
    let out = h.frame(&b, true, &open, 1_000, &w, &mut rng);
    assert_eq!(
        bodies_to(&out, b),
        vec![the_body(e.get("RELAY_GRANT (to B: req 9)"))]
    );
    assert_eq!(
        bodies_to(&out, a),
        vec![the_body(e.get("RELAY_GRANT (to A: req 0)"))]
    );
    assert_eq!(h.sets(), 1);
}

#[test]
fn ev6_a_small_relayed_path() {
    let (a, b) = ids();
    let p = RustCrypto;
    let v = vector("relay-ev");
    let e = v.get("EV6");
    let size = e.get("the path's size").number() as u16;
    assert_eq!(size, size::hub_figure(1232, 1232));
    same(
        "A's name for the path",
        &name::name(&p, &H, &b, &PathId([0x42; 8])),
        e.get("A's name for the path (where the cookie and small_path are kept)"),
    );
    let (mut h, _, _, _) = hub_with_ab(1, 1232);
    let mut send = |what: &str, env: &[u8], id: u8, from: PeerId, to: PeerId| {
        assert_eq!(
            envelope::parse_at_hub(env).unwrap().path_id,
            PathId([id; 8]),
            "{what}"
        );
        let f = h
            .forward(env, 1, &mut |q| *q == from, &mut |_| Some(1232))
            .unwrap_or_else(|d| panic!("{what}: {d:?}"));
        assert_eq!(f.to, to, "{what}");
        assert_eq!(f.fragment, env.len() > 1232, "{what}");
    };
    send(
        "the cookie request",
        &e.get("cookie request envelope").bytes(),
        0x42,
        a,
        b,
    );
    send(
        "the cookie reply",
        &e.get("cookie reply envelope").bytes(),
        0x43,
        b,
        a,
    );
    let frags = e.get("INIT fragment envelopes").list();
    let lens = e.get("their lengths").list();
    assert_eq!(frags.len(), 2);
    for (f, l) in frags.iter().zip(lens) {
        let env = f.bytes();
        assert_eq!(env.len() as u64, l.number());
        send("an INIT fragment", &env, 0x42, a, b);
    }
}

#[test]
fn ev7_the_hubs_figure() {
    let (a, b) = ids();
    let v = vector("relay-ev");
    let e = v.get("EV7");
    for row in e.get("figures (toward A, toward B) -> size").list() {
        let legs = row.get("legs").list();
        let (x, y) = (legs[0].number() as u16, legs[1].number() as u16);
        assert_eq!(
            u64::from(size::hub_figure(x, y)),
            row.get("size").number(),
            "({x}, {y})"
        );
    }
    let (mut h, _, mut w, out) = hub_with_ab(1, 1232);
    let Frame::Grant { size, .. } = out[0].1 else {
        panic!("{out:?}")
    };
    assert_eq!(u64::from(size), e.get("the grant at (1232, 1232)").number());
    w.size.insert(a, 1472);
    assert!(h.tick(1_000, &w).is_empty(), "the figure is still 1232");
    w.size.insert(b, 1472);
    let out = h.tick(2_000, &w);
    let both = e.get("after both confirm 1472");
    assert_eq!(bodies_to(&out, a), vec![both.get("RELAY_SIZE to A").text()]);
    assert_eq!(bodies_to(&out, b), vec![both.get("RELAY_SIZE to B").text()]);
}

fn row(file: &str, id: &str) -> Json {
    vector(file).get("rows").get(id).clone()
}

fn verdict(d: Drop) -> &'static str {
    match d {
        Drop::Malformed => "step 1",
        Drop::UnknownId => "step 2",
        Drop::Source => "step 3",
        Drop::Limit => "step 4",
        Drop::TooLong => "step 5",
        Drop::NoPath => "step 6",
    }
}

/// An envelope of `len` bytes on `id`: a transport packet's first byte, zeros after.
fn env_of(id: u8, len: usize) -> Vec<u8> {
    let mut inner = vec![0u8; len - envelope::HEADER];
    inner[0] = 0x06;
    envelope::wrap(PathId([id; 8]), &inner)
}

#[test]
fn en1_en2_en3_en21_what_the_hub_drops_and_what_it_forwards() {
    let (a, _) = ids();
    let r = row("relay-en-stepped", "EN1");
    let (mut h, _, _, _) = hub_with_ab(1, 1472);
    for x in r.get("results").list() {
        let got = h
            .forward(&x.get("bytes").bytes(), 1, &mut |q| *q == a, &mut |_| {
                Some(1472)
            })
            .unwrap_err();
        assert!(
            x.get("verdict").text().starts_with(verdict(got)),
            "{}: {got:?}",
            x.get("datagram").text()
        );
    }
    assert!(r.get("sent").list().is_empty());
    // EN2 and EN3: from an address on no Validated or Suspect path of A, dropped and
    // counted, ten thousand times; then A's real address: forwarded, the same bytes.
    let r2 = row("relay-en-stepped", "EN2");
    let r3 = row("relay-en-stepped", "EN3");
    let env = r3.get("forwarded").bytes();
    let counted = r3
        .get("counted")
        .get("step 3: the source is no Validated or Suspect path of the sender")
        .number();
    for _ in 0..counted {
        let d = h
            .forward(&env, 500, &mut |_| false, &mut |_| Some(1472))
            .unwrap_err();
        assert!(r2.get("verdict").text().starts_with(verdict(d)));
    }
    let (a, b) = ids();
    let c = h.set_counters(&a, &b).unwrap();
    assert_eq!((c.source, c.forwarded), (counted, 0));
    let f = h
        .forward(&env, 999, &mut |q| *q == a, &mut |_| Some(1472))
        .unwrap();
    assert_eq!(f.to, b);
    // EN21: a Suspect path's address passes the source check, which the daemon answers
    // from its pair table; the same bytes go on.
    let r21 = row("relay-en-stepped", "EN21");
    let env = r21.get("forwarded").bytes();
    assert!(
        h.forward(&env, 999, &mut |q| *q == a, &mut |_| Some(1472))
            .is_ok()
    );
}

#[test]
fn en4_en6_the_working_state_ends_a_set() {
    let (a, b) = ids();
    // EN4: A is no longer admitted; the datagram queued before is discarded at the
    // flush (§4 step 7); the one in flight finds no id; B gets RELAY_CLOSE.
    let r = row("relay-en-stepped", "EN4");
    let (mut h, _, mut w, _) = hub_with_ab(1, 1472);
    let env = env_of(0x42, 74);
    let queued = h
        .forward(&env, 1, &mut |q| *q == a, &mut |_| Some(1472))
        .unwrap();
    w.admitted.remove(&a);
    let out = h.recheck(&w);
    assert_eq!(
        bodies_to(&out, b),
        vec![r.get("to_B").get("RELAY_CLOSE").text()]
    );
    assert!(bodies_to(&out, a).is_empty());
    assert!(
        !h.alive(&queued.ticket),
        "{}",
        r.get("the_queued_one").text()
    );
    let d = h
        .forward(&env, 2, &mut |q| *q == a, &mut |_| Some(1472))
        .unwrap_err();
    assert!(r.get("the_in_flight_one").text().starts_with(verdict(d)));
    // EN6: may_talk ends: RELAY_CLOSE to both; the next envelope either way finds no id.
    let r = row("relay-en-stepped", "EN6");
    let (mut h, _, mut w, _) = hub_with_ab(1, 1472);
    w.no_talk = true;
    let out = h.recheck(&w);
    for c in r.get("closes").list() {
        let to = if c.get("to").text() == "A" { a } else { b };
        assert_eq!(bodies_to(&out, to), vec![c.get("RELAY_CLOSE").text()]);
    }
    for (id, key) in [(0x42, "A_to_B"), (0x43, "B_to_A")] {
        let d = h
            .forward(&env_of(id, 74), 2, &mut |_| true, &mut |_| Some(1472))
            .unwrap_err();
        assert!(r.get(key).text().starts_with(verdict(d)));
    }
}

#[test]
fn en7_refusals_with_their_codes() {
    let (a, b) = ids();
    let r = row("relay-en-stepped", "EN7");
    let open = Frame::Open {
        req: 7,
        peer: b,
        lanes: 1,
    };
    let results = r.get("results").list();
    let cases: [(&str, Code); 4] = [
        ("naming a removed member", Code::NotAdmitted),
        ("a pair no rule connects", Code::MayNotTalk),
        ("a peer with no session at this hub", Code::NoSession),
        ("one more set than the per-peer limit", Code::Limit),
    ];
    for (x, (what, code)) in results.iter().zip(cases) {
        assert!(x.get("RELAY_OPEN").text().starts_with(what));
        assert_eq!(x.get("code").number(), code as u64);
        let mut w = World::of(&[a, b, C], 1472);
        let mut cfg = hub::Config::default();
        match code {
            Code::NotAdmitted => {
                w.admitted.remove(&b);
            }
            Code::MayNotTalk => w.no_talk = true,
            Code::NoSession => {
                w.lanes.remove(&b);
            }
            Code::Limit => cfg.per_peer = 1,
        }
        let (mut h, mut rng) = fixed_hub(cfg);
        if code == Code::Limit {
            let c = Frame::Open {
                req: 1,
                peer: C,
                lanes: 1,
            };
            assert_eq!(h.frame(&a, true, &c, 0, &w, &mut rng).len(), 2);
        }
        let out = h.frame(&a, true, &open, 0, &w, &mut rng);
        assert_eq!(
            bodies_to(&out, a),
            vec![x.get("RELAY_REFUSE").text()],
            "{what}"
        );
        assert!(bodies_to(&out, b).is_empty());
        // The asker erases the set it held for the pair (§3).
        let p = RustCrypto;
        let mut m = Member::new();
        let sent = m.want(&H, &b, 1, 0);
        let Frame::Open { req, .. } = sent[0].1 else {
            panic!("{sent:?}")
        };
        let held = Frame::Grant {
            req,
            peer: b,
            lanes: 1,
            size: 1440,
            set_no: SetNo([0x40; 8]),
            ids: [k5net_relay::frames::LaneIds {
                send_id: PathId([0x3E; 8]),
                recv_id: PathId([0x3F; 8]),
            }; 4],
        };
        m.frame(&p, &H, true, &held, 0, &Lets(true));
        assert!(m.held(&H, &b).is_some());
        m.lanes_agreed(&b, 4, 1, &Lets(true));
        let (c, _) = m.frame(
            &p,
            &H,
            true,
            &Frame::Refuse { req: req + 1, code },
            2,
            &Lets(true),
        );
        assert_eq!(
            c,
            Change::Erased { hub: H, peer: b },
            "{}",
            x.get("the set A held for the pair").text()
        );
        assert!(m.held(&H, &b).is_none());
    }
}

#[test]
fn en9_en19_en28_a_members_answers_to_grants() {
    let (a, b) = ids();
    let p = RustCrypto;
    let ev = vector("relay-ev");
    let to_a = ev
        .get("EV3")
        .get("RELAY_GRANT (to A: req 7)")
        .get("body")
        .bytes();
    let grant = frame(0x39, &to_a);
    let r = row("relay-en-stepped", "EN9");
    let results = r.get("results").list();
    // On a session with a member: ignored.
    let mut m = Member::new();
    let (c, out) = m.frame(&p, &a, false, &grant, 0, &Lets(true));
    assert_eq!(
        (c, out.len()),
        (Change::None, 0),
        "{}",
        results[0].get("answer").text()
    );
    // A peer its policy doesn't allow, or whose admit is control-only: RELAY_CLOSE.
    for x in &results[1..3] {
        let mut m = Member::new();
        let (c, out) = m.frame(&p, &H, true, &grant, 0, &Lets(false));
        assert_eq!(c, Change::None);
        assert_eq!(bodies_to(&out, H), vec![hex_in(x.get("answer").text())]);
        assert!(m.held(&H, &b).is_none());
    }
    // Size 20.
    let mut small = to_a.clone();
    small[22..24].copy_from_slice(&20u16.to_le_bytes());
    let mut m = Member::new();
    let (_, out) = m.frame(&p, &H, true, &frame(0x39, &small), 0, &Lets(true));
    assert_eq!(
        bodies_to(&out, H),
        vec![hex_in(results[3].get("answer").text())]
    );
    assert!(m.held(&H, &b).is_none());
    // EN19: the same grant again keeps the set; its paths in Probing start their schedule
    // again (relay draft 27; the paths' half is k5-net-path's `en19_…` test).
    let r = row("relay-en-stepped", "EN19");
    let g = frame(0x39, &r.get("grant_to_A").bytes());
    let mut m = Member::new();
    let (c, _) = m.frame(&p, &H, true, &g, 0, &Lets(true));
    assert!(matches!(c, Change::Stored { .. }));
    let held = m.held(&H, &b);
    let (c, out) = m.frame(&p, &H, true, &g, 2_000, &Lets(true));
    assert_eq!((c, out.len()), (Change::Repeated { hub: H, peer: b }, 0));
    assert_eq!(m.held(&H, &b), held, "{}", r.get("required").text());
    let set = held.expect("the set");
    assert_eq!(
        vec![repeated_line("2", &set.set_no, set.lanes, false)],
        texts(r.get("A_log")),
        "EN19: its paths Validated"
    );
    // Its second run (relay draft 27): the same grant at 3 s with A's relayed path in
    // Probing. The relay layer answers the same; the record's line says what the paths
    // do, and k5-net-path's replay of this record runs that half.
    let (c, out) = m.frame(&p, &H, true, &g, 3_000, &Lets(true));
    assert_eq!((c, out.len()), (Change::Repeated { hub: H, peer: b }, 0));
    assert_eq!(m.held(&H, &b), held);
    assert_eq!(
        r.get("A_path_in_probing").get("lane").number(),
        0,
        "EN19: the lane the record names"
    );
    assert_eq!(
        vec![repeated_line("3", &set.set_no, set.lanes, true)],
        texts(r.get("A_log_in_probing")),
        "EN19: its path in Probing"
    );
    // EN28: the relayed lease is out: RELAY_CLOSE, nothing kept; the hub deletes the set
    // and tells B; then A's own open, and the new set.
    let r = row("relay-en-stepped", "EN28");
    let first = r.get("first");
    // The grant to A carries req 0: the set was B's request (req 9 wherever B opens, §9).
    let w = World::of(&[a, b, C], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let by_b = Frame::Open {
        req: 9,
        peer: a,
        lanes: 1,
    };
    let out = h.frame(&b, true, &by_b, 0, &w, &mut rng);
    let out: Vec<(PeerId, Frame)> = out.into_iter().filter(|(p, _)| *p == a).collect();
    assert_eq!(
        bodies_to(&out, a),
        vec![first.get("grant to A").text().to_string()]
    );
    let mut m = Member::new();
    let (c, back) = m.frame(&p, &H, true, &out[0].1, 0, &Lets(false));
    assert_eq!(c, Change::None);
    assert_eq!(
        bodies_to(&back, H),
        vec![hex_in(first.get("A's answer").text())]
    );
    let told = h.frame(&a, true, &back[0].1, 1, &w, &mut rng);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].0, b, "{}", first.get("the hub").text());
    assert_eq!(h.sets(), 0);
    let then = r.get("then");
    let open = frame(0x38, &then.get("A's RELAY_OPEN").bytes());
    let out = h.frame(&a, true, &open, 2, &w, &mut rng);
    assert_eq!(
        bodies_to(&out, a),
        vec![then.get("the new grant to A").text().to_string()]
    );
    let (c, _) = m.frame(&p, &H, true, &out[0].1, 2, &Lets(true));
    let Change::Stored { set, .. } = c else {
        panic!("{c:?}")
    };
    assert_eq!(
        format!("set {}", hex(&set.set_no.0)),
        then.get("A holds").text()
    );
}

#[test]
fn en11_the_forwarding_limit() {
    let (a, _) = ids();
    let r = row("relay-en-stepped", "EN11");
    let (mut h, _, _, _) = hub_with_ab(1, 1232);
    for x in r.get("results").list() {
        let len = x.get("length").number() as usize;
        let got = h.forward(&env_of(0x42, len), 1, &mut |q| *q == a, &mut |_| Some(1232));
        let v = x.get("verdict").text();
        match got {
            Ok(f) => {
                assert!(v.starts_with("forwarded"), "{len}: {v}");
                assert!(f.fragment, "don't fragment clear");
            }
            Err(d) => assert!(v.starts_with(verdict(d)), "{len}: {v}"),
        }
    }
    let (a, b) = ids();
    assert_eq!(h.set_counters(&a, &b).unwrap().too_long, 1);
}

#[test]
fn en18_frames_about_the_previous_set_are_ignored() {
    let (_, b) = ids();
    let p = RustCrypto;
    let r = row("relay-en-stepped", "EN18");
    let ev = vector("relay-ev");
    let old = frame(
        0x39,
        &ev.get("EV3")
            .get("RELAY_GRANT (to A: req 7)")
            .get("body")
            .bytes(),
    );
    let Frame::Grant {
        req,
        peer,
        lanes,
        size,
        ids,
        ..
    } = old
    else {
        unreachable!()
    };
    let new_no = SetNo([0x44, 0x44, 0x44, 0x44, 0x45, 0x44, 0x44, 0x44]);
    let mut m = Member::new();
    m.frame(&p, &H, true, &old, 0, &Lets(true));
    let new = Frame::Grant {
        req,
        peer,
        lanes,
        size,
        set_no: new_no,
        ids,
    };
    m.frame(&p, &H, true, &new, 5_000, &Lets(true));
    for (ctype, key) in [(0x3B, "close"), (0x3C, "size")] {
        let f = frame(ctype, &r.get(key).bytes());
        let (c, out) = m.frame(&p, &H, true, &f, 7_000, &Lets(true));
        assert_eq!((c, out.len()), (Change::None, 0), "{key}");
    }
    assert_eq!(m.held(&H, &b).unwrap().set_no, new_no);
}

/// Replays the frames of a clocked row's account at the hub: the frames sent to the hub
/// at each second, then the hub's timers that second; what the hub sends to each peer,
/// in order, must be the row's frames to that peer, byte for byte.
fn replay(account: &Json, until: u64, w: &mut World, b_gone_at: Option<u64>) {
    replay_with(account, until, w, b_gone_at, None);
}

/// [`replay`], and with `restart_at` the hub restarts at that second (EN15, EN31): its
/// table and its sessions are gone, and the new process draws [`Restarted`]'s bytes. A
/// frame the record marks "dropped at the hub" came on no normal session (§3 step 1:
/// the restarted hub has none with its sender); any other frame after the restart came
/// on the sender's new session, which it has from then on.
fn replay_with(
    account: &Json,
    until: u64,
    w: &mut World,
    b_gone_at: Option<u64>,
    restart_at: Option<u64>,
) {
    let (a, b) = ids();
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let mut rng2 = Restarted {
        process: false,
        next: 0x45,
    };
    let mut restarted = false;
    let frames = account.get("frames").list();
    let mut got: HashMap<PeerId, Vec<(u64, String)>> = HashMap::new();
    for t in 0..=until {
        if b_gone_at == Some(t) {
            w.any.remove(&b);
        }
        if restart_at == Some(t) {
            h = Hub::with_first_counter(hub::Config::default(), &mut rng2, 0x5151_5151);
            restarted = true;
            w.any.clear();
            w.lanes.clear();
        }
        let ms = t * 1_000;
        for f in frames {
            if f.get("t").number() != t || f.get("to").text() != "hub" {
                continue;
            }
            let from = if f.get("from").text() == "A" { a } else { b };
            let fr = frame(ctype_of(f.get("frame").text()), &f.get("body").bytes());
            let normal = f.opt("dropped at the hub").is_none();
            if restarted && normal {
                w.any.insert(from);
                w.lanes.insert(from, 4);
            }
            let out = if restarted {
                h.frame(&from, normal, &fr, ms, w, &mut rng2)
            } else {
                h.frame(&from, normal, &fr, ms, w, &mut rng)
            };
            if !normal {
                assert!(
                    out.is_empty(),
                    "a frame dropped at the hub answered: {out:?}"
                );
            }
            for (to, o) in out {
                got.entry(to).or_default().push((t, hex(&o.encode())));
            }
        }
        for (to, o) in h.tick(ms, w) {
            got.entry(to).or_default().push((t, hex(&o.encode())));
        }
    }
    for (who, id) in [("A", a), ("B", b)] {
        let want: Vec<(u64, String)> = frames
            .iter()
            .filter(|f| f.get("to").text() == who)
            .map(|f| (f.get("t").number(), the_body(f)))
            .collect();
        assert_eq!(
            got.remove(&id).unwrap_or_default(),
            want,
            "the hub's frames to {who}"
        );
    }
}

#[test]
fn en14_en16_en17_the_hubs_frames_over_time() {
    let (a, b) = ids();
    let r = row("relay-en-clocked", "EN14");
    let mut w = World::of(&[a, b], 1472);
    replay(r.get("idle_set"), 301, &mut w, None);
    let mut w = World::of(&[a, b], 1472);
    replay(r.get("peer_with_no_session"), 32, &mut w, Some(1));
    for id in ["EN16", "EN17"] {
        let r = row("relay-en-clocked", id);
        let mut w = World::of(&[a, b], 1472);
        replay(r.get("account"), 20, &mut w, None);
    }
    // Relay draft 10: the hub restarts at 5 s.
    for id in ["EN15", "EN31"] {
        let r = row("relay-en-clocked", id);
        let mut w = World::of(&[a, b], 1472);
        replay_with(r.get("account"), 30, &mut w, None, Some(5));
    }
}

/// What a member's own path to the hub and its relayed path to the other peer are at a
/// second of a clocked row: whether the hub path is Validated, and the relayed path's
/// state as [`Member::tick`] is told it.
struct Paths {
    hub_ok: fn(u64) -> bool,
    stuck: fn(u64) -> Option<Stuck>,
}

/// Relay draft 10's clocked rows from the member's side (§3's third and fourth cases):
/// a [`Member`] given the row's frames to it, its paths as the row's input states them
/// (each second, as the reference's clock), and a new session with the hub at `session`
/// (§3's second case). What it sends that goes on the wire must be the row's frames from
/// it, second for second; an open handed to K5P while its own path to the hub is not
/// Validated waits for a path and is never on the wire (EN31). The `req` of an open is
/// the member's own number (§3) and is not compared; frames the row sends it name the
/// request it has in flight for that pair.
fn replay_member(account: &Json, who: &str, until: u64, paths: &Paths, session: Option<u64>) {
    let p = RustCrypto;
    let (a, b) = ids();
    let other = if who == "A" { b } else { a };
    let frames = account.get("frames").list();
    let mut m = Member::new();
    let mut wire: Vec<(u64, String)> = Vec::new();
    let mut held_req: Option<u32> = None;
    let mut sent = |t: u64, out: Vec<(PeerId, Frame)>, held_req: &mut Option<u32>| {
        for (hub, f) in out {
            assert_eq!(hub, H);
            if let Frame::Open { req, .. } = f {
                *held_req = Some(req);
            }
            if (paths.hub_ok)(t) || session.is_some_and(|s| t >= s) {
                let body = f.encode();
                wire.push((t, format!("{} {}", f.ctype(), hex(&body[4..]))));
            }
        }
    };
    for t in 0..=until {
        let ms = t * 1_000;
        if who == "A" && t == 0 {
            let out = m.want(&H, &other, 1, ms);
            sent(t, out, &mut held_req);
        }
        if session == Some(t) {
            let out = m.hub_session(&H, false, ms, &Lets(true));
            sent(t, out, &mut held_req);
        }
        let st = (paths.stuck)(t);
        let ok = (paths.hub_ok)(t);
        let probing = move |h: &PeerId, q: &PeerId| if *h == H && *q == other { st } else { None };
        let hub_ok = move |h: &PeerId| *h != H || ok;
        let out = m.tick(ms, &Lets(true), &probing, &hub_ok);
        sent(t, out, &mut held_req);
        for f in frames {
            if f.get("t").number() != t || f.get("to").text() != who {
                continue;
            }
            if matches!(f.opt("lost"), Some(Json::Bool(true))) {
                continue;
            }
            let mut body = f.get("body").bytes();
            let ctype = ctype_of(f.get("frame").text());
            // The request it names is the one this member has in flight (its own
            // number), when the row's is not 0.
            if matches!(ctype, 0x39 | 0x3A) && body[..4] != [0; 4] {
                let req = held_req.expect("a request in flight");
                body[..4].copy_from_slice(&req.to_le_bytes());
            }
            let fr = Frame::decode(ctype, &body).expect("the row's frame");
            let (_, out) = m.frame(&p, &H, true, &fr, ms, &Lets(true));
            sent(t, out, &mut held_req);
        }
    }
    let want: Vec<(u64, String)> = frames
        .iter()
        .filter(|f| f.get("to").text() == "hub" && f.opt("from").map(|x| x.text()) == Some(who))
        .map(|f| {
            let body = f.get("body").bytes();
            (
                f.get("t").number(),
                format!("{} {}", ctype_of(f.get("frame").text()), hex(&body[4..])),
            )
        })
        .collect();
    assert_eq!(wire, want, "{who}'s frames to the hub on the wire");
    assert!(
        m.held(&H, &other).is_some(),
        "{who} holds the set at the end"
    );
}

/// Relay draft 10, the reference's clocked rows from the members' side: EN15 (the hub
/// restarts at 5 s; the relayed paths, Validated until then, go to Probing at 11 s, and
/// each member opens at once, resends at 1, 2 and 4 s, opens again 10 s after the first;
/// `DEAD_AFTER` gives each a new session at 26 s), EN17 (B's path goes to Probing at
/// 5 s when the close to it is lost: B opens at once) and EN31 (A's own path to the hub
/// goes to Probing at 8 s, before its relayed path at 11 s: A hands one open to K5P,
/// which never goes on the wire, and nothing else until its new session at 26 s; B as in
/// EN15).
#[test]
fn en15_en17_en31_a_members_opens_over_time() {
    let worked_11_to_26 = |t: u64| {
        (11..26).contains(&t).then_some(Stuck {
            since: Some(11_000),
            worked: true,
        })
    };
    let always = |_: u64| true;
    let validated = Paths {
        hub_ok: always,
        stuck: worked_11_to_26,
    };
    let r = row("relay-en-clocked", "EN15");
    replay_member(r.get("account"), "A", 30, &validated, Some(26));
    replay_member(r.get("account"), "B", 30, &validated, Some(26));
    let r = row("relay-en-clocked", "EN17");
    let b_at_5 = Paths {
        hub_ok: always,
        stuck: |t| {
            (t == 5).then_some(Stuck {
                since: Some(5_000),
                worked: true,
            })
        },
    };
    replay_member(r.get("account"), "B", 20, &b_at_5, None);
    let r = row("relay-en-clocked", "EN31");
    let a_hub_down = Paths {
        hub_ok: |t| !(8..26).contains(&t),
        stuck: |t| {
            (11..26).contains(&t).then_some(Stuck {
                since: None,
                worked: true,
            })
        },
    };
    replay_member(r.get("account"), "A", 30, &a_hub_down, Some(26));
    replay_member(r.get("account"), "B", 30, &validated, Some(26));
}

/// Relay draft 11's EN32 (the reference's `relay-en-clocked` rows.EN32): the repeats of
/// §3's third case and nothing else. A's relayed path to B, Validated until then, goes to
/// Probing at 5 s and stays there to 174 s, with A's path to the hub Validated: A opens in
/// the step it goes to Probing and again 10, 20, 40, 100 and 160 s after that first one
/// (offsets from the first, not gaps between opens: none at 30, 70 or 130 s). The hub
/// answers each with the same set, to A and to B, byte for byte as the row's frames.
#[test]
fn en32_the_reopens_are_offsets_from_the_first() {
    let (a, b) = ids();
    let r = row("relay-en-clocked", "EN32");
    let numbers = |k: &str| -> Vec<u64> { r.get(k).list().iter().map(Json::number).collect() };
    assert_eq!(numbers("opens"), vec![5, 15, 25, 45, 105, 165]);
    assert_eq!(numbers("offsets"), vec![0, 10, 20, 40, 100, 160]);
    let mut w = World::of(&[a, b], 1472);
    replay(r.get("account"), 175, &mut w, None);
    let probing_5_to_174 = Paths {
        hub_ok: |_| true,
        stuck: |t| {
            (5..175).contains(&t).then_some(Stuck {
                since: Some(5_000),
                worked: true,
            })
        },
    };
    replay_member(r.get("account"), "A", 175, &probing_5_to_174, None);
}

/// A row of the reference's own records (`tools/k5p-ref/vectors/{file}.json`, whose
/// `rows` are a list, each with its `id`): relay draft 14's rows are there.
fn ref_row(file: &str, id: &str) -> Json {
    let path = format!(
        "{}/../../tools/k5p-ref/vectors/{file}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    Json::parse(&text)
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id} in {file}"))
        .clone()
}

/// A list of whole seconds in a record.
fn seconds(j: &Json) -> Vec<u64> {
    j.list().iter().map(Json::number).collect()
}

/// A record's number that may be written `135.0`, in ms.
fn ms_of(j: &Json) -> u64 {
    let x: f64 = j
        .text()
        .parse()
        .unwrap_or_else(|_| panic!("not a number: {j:?}"));
    (x * 1_000.0) as u64
}

fn kind(f: &Frame) -> &'static str {
    match f {
        Frame::Open { .. } => "RELAY_OPEN",
        Frame::Grant { .. } => "RELAY_GRANT",
        Frame::Refuse { .. } => "RELAY_REFUSE",
        Frame::Close { .. } => "RELAY_CLOSE",
        Frame::Size { .. } => "RELAY_SIZE",
    }
}

/// Relay draft 14's rows on a real hub and two real members, clocked by the second in
/// §9's order: the actions the row states by hand, the frames delivered, each member's
/// timers (A, then B), the hub's. A needs the path every second (by hand). A frame a
/// member sends reaches the hub in that second, and the hub's answers reach the members
/// in it too, except B's `RELAY_CLOSE` of a grant, which reaches the hub 1 s later (EN33's
/// input: "the hub closes to A 1 second after A's grant arrived").
struct Draft14 {
    a_id: PeerId,
    b_id: PeerId,
    h: Hub,
    rng: Fixed,
    w: World,
    a: Member,
    b: Member,
    /// B's relayed lease for A is out.
    b_out: bool,
    /// The rules let A and B talk (EN35 c and d change it).
    talk: bool,
    late: Vec<(u64, Frame)>,
    a_opens: Vec<u64>,
    b_opens: Vec<u64>,
    /// `(t, who, frame)` for the record's steps: what reaches A ("to A") and what B
    /// sends ("B").
    steps: Vec<(u64, String, String)>,
}

impl Draft14 {
    fn new(cfg: hub::Config, b_out: bool) -> Draft14 {
        let (a_id, b_id) = ids();
        let (h, rng) = fixed_hub(cfg);
        Draft14 {
            a_id,
            b_id,
            h,
            rng,
            w: World::of(&[a_id, b_id], 1472),
            a: Member::new(),
            b: Member::new(),
            b_out,
            talk: true,
            late: Vec::new(),
            a_opens: Vec::new(),
            b_opens: Vec::new(),
            steps: Vec::new(),
        }
    }

    /// `out`, sent by `from` at second `t`, and everything it leads to in that second.
    fn send(&mut self, t: u64, from: PeerId, out: Vec<(PeerId, Frame)>) {
        let ms = t * 1_000;
        let mut q: std::collections::VecDeque<(PeerId, Frame)> = out
            .into_iter()
            .map(|(hub, f)| {
                assert_eq!(hub, H, "a frame to another hub");
                (from, f)
            })
            .collect();
        while let Some((from, f)) = q.pop_front() {
            if from == self.b_id {
                self.steps.push((t, "B".into(), kind(&f).into()));
            }
            if matches!(f, Frame::Open { .. }) {
                if from == self.a_id {
                    self.a_opens.push(t);
                } else {
                    self.b_opens.push(t);
                }
            }
            if from == self.b_id && matches!(f, Frame::Close { .. }) {
                self.late.push((t + 1, f));
                continue;
            }
            let back = self.h.frame(&from, true, &f, ms, &self.w, &mut self.rng);
            q.extend(self.deliver(t, back));
        }
    }

    /// The hub's frames `back` delivered to the members at second `t`: what they answer.
    fn deliver(&mut self, t: u64, back: Vec<(PeerId, Frame)>) -> Vec<(PeerId, Frame)> {
        let ms = t * 1_000;
        let mut q = Vec::new();
        for (to, g) in back {
            let answer = if to == self.a_id {
                self.steps.push((t, "to A".into(), kind(&g).into()));
                self.a
                    .frame(&RustCrypto, &H, true, &g, ms, &Lets(self.talk))
                    .1
            } else {
                assert_eq!(to, self.b_id);
                let view = self.b_view();
                self.b.frame(&RustCrypto, &H, true, &g, ms, &view).1
            };
            q.extend(answer.into_iter().map(|(hub, f)| {
                assert_eq!(hub, H);
                (to, f)
            }));
        }
        q
    }

    /// The rest of second `t`, after the actions by hand: B's late closes, A's need,
    /// the members' timers, the hub's.
    fn rest(&mut self, t: u64) {
        let ms = t * 1_000;
        let due: Vec<Frame> = self
            .late
            .iter()
            .filter(|(at, _)| *at == t)
            .map(|(_, f)| *f)
            .collect();
        self.late.retain(|(at, _)| *at != t);
        for f in due {
            let back = self
                .h
                .frame(&self.b_id, true, &f, ms, &self.w, &mut self.rng);
            let more = self.deliver(t, back);
            for (from, f) in more {
                self.send(t, from, vec![(H, f)]);
            }
        }
        // A needs the path every second while the rules let the two talk.
        if self.talk {
            let b_id = self.b_id;
            let out = self.a.want(&H, &b_id, 1, ms);
            self.send(t, self.a_id, out);
        }
        let none = |_: &PeerId, _: &PeerId| None;
        let ok = |_: &PeerId| true;
        let out = self.a.tick(ms, &Lets(self.talk), &none, &ok);
        self.send(t, self.a_id, out);
        let view = self.b_view();
        let out = self.b.tick(ms, &view, &none, &ok);
        self.send(t, self.b_id, out);
        let back = self.h.tick(ms, &self.w);
        let more = self.deliver(t, back);
        for (from, f) in more {
            self.send(t, from, vec![(H, f)]);
        }
    }

    /// B's view of A now.
    fn b_view(&self) -> Rules16 {
        Rules16 {
            out: self.b_out,
            talk: self.talk,
        }
    }

    /// An entry that ends (`talk` false) or restores `may_talk(A, B)`, accepted by the
    /// hub, A and B at second `t`, before anything else in that second: the hub checks its
    /// sets again (§7), and each member does what it does in the step of a change of its
    /// state ([`recheck`]). The frames each of them sent then: `[the hub, A, B]`.
    fn entry(&mut self, t: u64, talk: bool) -> [u64; 3] {
        let ms = t * 1_000;
        self.talk = talk;
        self.w.no_talk = !talk;
        let back = self.h.recheck(&self.w);
        let hub_sent = back.len() as u64;
        let more = self.deliver(t, back);
        for (from, f) in more {
            self.send(t, from, vec![(H, f)]);
        }
        let out = recheck(&mut self.a, &Lets(talk), ms);
        let a_sent = out.len() as u64;
        self.send(t, self.a_id, out);
        let view = self.b_view();
        let out = recheck(&mut self.b, &view, ms);
        let b_sent = out.len() as u64;
        self.send(t, self.b_id, out);
        [hub_sent, a_sent, b_sent]
    }

    /// B's relayed lease for A holds again at second `t`: the step of that change
    /// ([`recheck`]), whatever the rules then say.
    fn lease_returns(&mut self, t: u64) {
        self.b_out = false;
        let view = self.b_view();
        let out = recheck(&mut self.b, &view, t * 1_000);
        self.send(t, self.b_id, out);
    }

    /// The record's steps of `case` that this replay names: frames to A, frames from B.
    fn record_steps(case: &Json) -> Vec<(u64, String, String)> {
        case.get("steps")
            .list()
            .iter()
            .filter_map(|s| {
                let who = s.get("who").text();
                let what = s.get("what").text().split(' ').next().unwrap_or("");
                ((who == "to A" || who == "B") && what.starts_with("RELAY_"))
                    .then(|| (s.get("t (s)").number(), who.to_string(), what.to_string()))
            })
            .collect()
    }
}

/// Relay draft 14's EN35 (the reference's `relay-draft-14` rows.EN35): as EN33 to the
/// close at 33 s after which A's wait is 40 s; B's relayed lease for A holds again at
/// 43 s. (a) B opens in that step, the hub grants to both, both keep the set, and A's
/// wait is over: A sends no open, B no second. (b) B restarted at 40 s (its marks are
/// lost): B sends none, and A's next open is at 73 s, 40 s after that close.
#[test]
fn en35_the_peer_that_did_not_keep_a_grant_opens_when_its_lease_is_back() {
    let r = ref_row("relay-draft-14", "EN35");
    for (name, restart) in [("(a)", None), ("(b) B restarted at 40 s", Some(40))] {
        let case = r.get("cases").get(name);
        let mut d = Draft14::new(hub::Config::default(), true);
        for t in 0..=140u64 {
            if restart == Some(t) {
                d.b = Member::new();
            }
            if t == 43 {
                d.b_out = false;
                let out = d.b.lease_back(&LeaseOut(false), 1, t * 1_000, &|h| *h == H);
                d.send(t, d.b_id, out);
            }
            d.rest(t);
        }
        assert_eq!(
            d.a_opens,
            seconds(case.get("A's RELAY_OPENs (s)")),
            "{name}: A's opens"
        );
        assert_eq!(
            d.b_opens,
            seconds(case.get("B's RELAY_OPENs (s)")),
            "{name}: B's opens"
        );
        let (a_id, b_id) = (d.a_id, d.b_id);
        let (ha, hb) = (d.a.held(&H, &b_id), d.b.held(&H, &a_id));
        assert_eq!(
            ha.is_some(),
            matches!(case.get("A holds the set at the end"), Json::Bool(true)),
            "{name}: A holds"
        );
        assert_eq!(
            hb.is_some(),
            matches!(case.get("B holds the set at the end"), Json::Bool(true)),
            "{name}: B holds"
        );
        assert_eq!(
            ha.map(|x| x.set_no),
            hb.map(|x| x.set_no),
            "{name}: one set"
        );
        assert_eq!(d.a.waiting(&H, &b_id), None, "{name}: A's wait is over");
        let mut got = d.steps.clone();
        got.sort();
        let mut want = Draft14::record_steps(case);
        want.sort();
        assert_eq!(got, want, "{name}: the frames to A and from B");
    }
}

/// Relay drafts 16 and 17's EN35 (c) and (d) (the reference's `relay-draft-14`
/// rows.EN35): as (a), with A, B and the hub accepting an entry that ends `may_talk(A, B)`
/// and one that restores it; A needs the path every second while the rules let the two
/// talk. (c) The rules go at 35 s and come back at 38 s, while B's lease is out: a change
/// of the rules forgets no mark, so B sends its one `RELAY_OPEN` at 43 s, and nothing for
/// the pair at either entry; A sends none. (d) The rules go at 38 s and come back at
/// 53 s; the lease returns at 43 s, while they forbid the pair: B sends no `RELAY_OPEN`,
/// at 43 s or at 53 s, and holds no mark after 43 s (the marks go in the lease's step
/// either way); A's wait of 40 s runs on across the change of the rules, its next open
/// at 73 s, and that set is kept. At each entry the frames the hub, A and B send are the
/// record's (none), and A's wait is as it was before it.
#[test]
fn en35_c_d_a_change_of_the_rules_forgets_no_mark_and_the_leases_step_forgets_them() {
    let r = ref_row("relay-draft-14", "EN35");
    for name in [
        "(c) the rules go at 35 s and come back at 38 s",
        "(d) the rules go at 38 s and come back at 53 s; the lease returns at 43 s",
    ] {
        let case = r.get("cases").get(name);
        let entries: Vec<(u64, bool, [u64; 3])> = case
            .get("the entries")
            .list()
            .iter()
            .map(|e| {
                (
                    e.get("t (s)").number(),
                    matches!(e.get("may_talk(A, B)"), Json::Bool(true)),
                    [
                        e.get("the hub sent").number(),
                        e.get("A sent").number(),
                        e.get("B sent").number(),
                    ],
                )
            })
            .collect();
        assert_eq!(entries.len(), 2, "{name}: two entries");
        assert!(
            !entries[0].1 && entries[1].1,
            "{name}: the rules go, then come back"
        );
        let mut d = Draft14::new(hub::Config::default(), true);
        let (a_id, b_id) = (d.a_id, d.b_id);
        let mut marks_after = None;
        for t in 0..=140u64 {
            for &(at, talk, want) in &entries {
                if at == t {
                    let wait = d.a.waiting(&H, &b_id);
                    assert_eq!(d.entry(t, talk), want, "{name}: sent at the entry at {t} s");
                    assert_eq!(
                        d.a.waiting(&H, &b_id),
                        wait,
                        "{name}: A's wait runs on across the entry at {t} s"
                    );
                }
            }
            if t == 43 {
                d.lease_returns(t);
                marks_after = Some(d.b.marks().to_vec());
            }
            d.rest(t);
        }
        assert_eq!(
            d.a_opens,
            seconds(case.get("A's RELAY_OPENs (s)")),
            "{name}: A's opens"
        );
        assert_eq!(
            d.b_opens,
            seconds(case.get("B's RELAY_OPENs (s)")),
            "{name}: B's opens"
        );
        assert_eq!(
            marks_after.expect("the lease's step").len(),
            case.get("B's marks after its lease's step").list().len(),
            "{name}: B's marks after its lease's step"
        );
        let (ha, hb) = (d.a.held(&H, &b_id), d.b.held(&H, &a_id));
        assert_eq!(
            ha.is_some(),
            matches!(case.get("A holds the set at the end"), Json::Bool(true)),
            "{name}: A holds"
        );
        assert_eq!(
            hb.is_some(),
            matches!(case.get("B holds the set at the end"), Json::Bool(true)),
            "{name}: B holds"
        );
        assert_eq!(
            ha.map(|x| x.set_no),
            hb.map(|x| x.set_no),
            "{name}: one set"
        );
        assert_eq!(d.a.waiting(&H, &b_id), None, "{name}: A's wait is over");
        let mut got = d.steps.clone();
        got.sort();
        let mut want = Draft14::record_steps(case);
        want.sort();
        assert_eq!(got, want, "{name}: the frames to A and from B");
    }
}

/// Relay draft 14's EN36 (the reference's `relay-draft-14` rows.EN36): A is refused with
/// code 4 at 0 and 10 s (its wait then 20 s); at 15 s its session with the hub is lost
/// and a new one Established, none counting before. In both cases A opens at 15 s, its
/// wait notwithstanding. (a) The hub then has room (here a hub whose limit is not
/// reached): the set is granted, and the wait is over. (b) Code 4 again: the wait
/// doubles to 40 s, A's next open is at 55 s; refused, its wait is then 80 s, to 135 s.
#[test]
fn en36_the_open_after_a_gap_is_held_by_no_wait_and_ends_none() {
    let r = ref_row("relay-draft-14", "EN36");
    let full = hub::Config {
        per_peer: 0,
        ..hub::Config::default()
    };
    for (name, room) in [("(a) the hub has room", true), ("(b) code 4 again", false)] {
        let case = r.get("cases").get(name);
        let mut d = Draft14::new(full, false);
        let mut gap = Vec::new();
        for t in 0..=120u64 {
            if t == 15 {
                if room {
                    d.h = fixed_hub(hub::Config::default()).0;
                }
                let out = d.a.hub_session(&H, false, t * 1_000, &Lets(true));
                gap.extend(out.iter().map(|_| t));
                d.send(t, d.a_id, out);
            }
            d.rest(t);
        }
        assert_eq!(
            d.a_opens,
            seconds(case.get("A's RELAY_OPENs (s)")),
            "{name}: A's opens"
        );
        assert_eq!(gap, seconds(case.get("the gap's open at")), "{name}");
        let wait = case.get("A's wait at the end (not before, the wait)");
        let want = match wait {
            Json::Null => None,
            w => Some((ms_of(&w.list()[0]), ms_of(&w.list()[1]))),
        };
        let b_id = d.b_id;
        assert_eq!(d.a.waiting(&H, &b_id), want, "{name}: A's wait at the end");
        assert_eq!(
            d.a.held(&H, &b_id).is_some(),
            matches!(case.get("A holds the set at the end"), Json::Bool(true)),
            "{name}: A holds"
        );
        let mut got: Vec<_> = d.steps.iter().filter(|s| s.1 == "to A").cloned().collect();
        got.sort();
        let mut want = Draft14::record_steps(case);
        want.sort();
        assert_eq!(got, want, "{name}: the frames to A");
    }
}

/// A peer as the reference's logs name it: its first 4 bytes, in hex.
fn short(p: &PeerId) -> String {
    hex(&p[..4])
}

/// A record's `true` or `false`.
fn flag(j: &Json) -> bool {
    match j {
        Json::Bool(b) => *b,
        other => panic!("not true or false: {other:?}"),
    }
}

/// A record's list of texts.
fn texts(j: &Json) -> Vec<String> {
    j.list().iter().map(|x| x.text().to_string()).collect()
}

/// A log line of a grant that came again with the `set_no` of the set held, as the
/// reference writes it at `t` (relay §3, "The same `set_no`"; draft 27): with the set's
/// paths Validated nothing changes; with them in Probing their schedule starts again.
/// The records have the second form for a set of one lane only.
fn repeated_line(t: &str, set_no: &SetNo, lanes: u8, in_probing: bool) -> String {
    if !in_probing {
        return format!(
            "t={t} grant for set {}: the set held; nothing changes",
            hex(&set_no.0)
        );
    }
    assert_eq!(lanes, 1, "the records word this for one lane");
    format!(
        "t={t} grant for set {}: the set held; its path(s) in Probing (lane 0) start their \
         probing schedule again (relay draft 27)",
        hex(&set_no.0)
    )
}

/// A log line of a set stored: as the reference writes it.
fn stored_line(t: u64, set: &k5net_relay::member::Held) -> String {
    format!(
        "t={t} stored set {}, {} lane(s), size {}; its paths in Probing",
        hex(&set.set_no.0),
        set.lanes,
        set.size
    )
}

/// One run of relay draft 18's EN37 on a real hub and two real members, by the second,
/// with what each did written as the record writes it. A sends its open at 0 s and stores
/// the grant, as B does; the relayed paths are Validated at once (their probes answered:
/// the record's world). At 5 s A is behind the door ([`Member::set_behind`]); its
/// SUSPENSION frame reaches the hub, which acts on it in that step (A no longer
/// admitted), or is `lost`. In the lost case B's envelope at 6 s is forwarded and finds
/// no id at A, and B's relayed path goes to Probing then (its probes are dropped at A):
/// B's re-opens follow (§3's third case).
struct En37 {
    a: PeerId,
    b: PeerId,
    h: Hub,
    rng: Fixed,
    w: World,
    ma: Member,
    mb: Member,
    /// B's relayed path in Probing since (ms).
    b_probing: Option<u64>,
    /// `(t, to, from, frame, body)` of every frame sent, in order.
    frames: Vec<(u64, String, Option<String>, String, String)>,
    events: Vec<(u64, String, String)>,
    b_opens: Vec<u64>,
    /// `(t, at, frame, why)`.
    dropped: Vec<(u64, String, String, String)>,
    a_log: Vec<String>,
    b_log: Vec<String>,
    hub_log: Vec<String>,
    /// The record's frames to the hub, by time and sender: the request numbers the
    /// reference gives (§9's vectors: A's 7, B's 9), which a member draws for itself.
    rec_opens: Vec<(u64, String, u32)>,
}

impl En37 {
    fn new(case: &Json) -> En37 {
        let (a, b) = ids();
        let (h, rng) = fixed_hub(hub::Config::default());
        let rec_opens = case
            .get("frames")
            .list()
            .iter()
            .filter(|f| f.get("to").text() == "hub" && f.get("frame").text() == "RELAY_OPEN")
            .map(|f| {
                let Frame::Open { req, .. } = frame(0x38, &f.get("body").bytes()) else {
                    unreachable!()
                };
                (f.get("t").number(), f.get("from").text().to_string(), req)
            })
            .collect();
        En37 {
            a,
            b,
            h,
            rng,
            w: World::of(&[a, b, C], 1472),
            ma: Member::new(),
            mb: Member::new(),
            b_probing: None,
            frames: Vec::new(),
            events: Vec::new(),
            b_opens: Vec::new(),
            dropped: Vec::new(),
            a_log: Vec::new(),
            b_log: Vec::new(),
            hub_log: Vec::new(),
            rec_opens,
        }
    }

    fn who(&self, p: &PeerId) -> &'static str {
        if *p == self.a {
            "A"
        } else if *p == self.b {
            "B"
        } else {
            panic!("a peer of neither name")
        }
    }

    /// What a member sent the hub at second `t`.
    fn hub_gets(&mut self, t: u64, from: PeerId, out: Vec<(PeerId, Frame)>) {
        let p = RustCrypto;
        for (hub, f) in out {
            assert_eq!(hub, H, "a frame to another hub");
            let who = self.who(&from);
            let f = match f {
                Frame::Open { peer, lanes, .. } => {
                    let k = self
                        .rec_opens
                        .iter()
                        .position(|(at, w, _)| *at == t && w == who)
                        .unwrap_or_else(|| {
                            panic!("{who}'s RELAY_OPEN at {t} s: none in the record")
                        });
                    let (_, _, req) = self.rec_opens.remove(k);
                    if who == "B" {
                        self.b_opens.push(t);
                    }
                    Frame::Open { req, peer, lanes }
                }
                f => f,
            };
            self.frames.push((
                t,
                "hub".into(),
                Some(who.into()),
                kind(&f).into(),
                hex(&f.encode()),
            ));
            let sets = self.h.sets();
            let back = self
                .h
                .frame(&from, true, &f, t * 1_000, &self.w, &mut self.rng);
            let grants: Vec<Frame> = back
                .iter()
                .filter(|(_, g)| matches!(g, Frame::Grant { .. }))
                .map(|(_, g)| *g)
                .collect();
            if let Some(Frame::Grant {
                set_no,
                lanes,
                size,
                ..
            }) = grants.first()
            {
                if self.h.sets() > sets {
                    self.hub_log.push(format!(
                        "t={t} made set {}, {lanes} lane(s), size {size}",
                        hex(&set_no.0)
                    ));
                } else if back.len() == 2 && grants.len() == 2 {
                    self.hub_log.push(format!(
                        "t={t} open from {}: set {} exists: its grant again, to both",
                        short(&from),
                        hex(&set_no.0)
                    ));
                }
            }
            self.deliver(t, back, &p);
        }
    }

    /// The hub's frames delivered at second `t`.
    fn deliver(&mut self, t: u64, back: Vec<(PeerId, Frame)>, p: &RustCrypto) {
        for (to, f) in back {
            let who = self.who(&to);
            self.frames
                .push((t, who.into(), None, kind(&f).into(), hex(&f.encode())));
            let (a, b) = (self.a, self.b);
            // Whether the relayed path of the machine the frame is for is in Probing: B's
            // is, from the step its envelopes are dropped at A; A's is not followed here.
            let in_probing = to == b && self.b_probing.is_some();
            let (m, log, other) = if to == a {
                (&mut self.ma, &mut self.a_log, b)
            } else {
                (&mut self.mb, &mut self.b_log, a)
            };
            let behind = m.counters().behind_dropped;
            let held = m.held(&H, &other);
            let (c, ans) = m.frame(p, &H, true, &f, t * 1_000, &Lets(true));
            if m.counters().behind_dropped > behind {
                assert!(ans.is_empty() && c == Change::None, "{c:?} {ans:?}");
                self.dropped.push((
                    t,
                    who.into(),
                    kind(&f).into(),
                    format!(
                        "relay 3/door (ctype 0x{:02x} behind the door: dropped, answered with nothing)",
                        f.ctype()
                    ),
                ));
            }
            match (c, f) {
                (Change::Stored { set, .. }, _) => {
                    log.push(stored_line(t, &set));
                    for l in 0..set.lanes {
                        log.push(format!(
                            "t={t} relayed path to {} lane {l} Validated (its probe answered)",
                            short(&other)
                        ));
                    }
                }
                // Relay draft 27: the repeat starts the probing schedule again on the
                // set's paths that are in Probing, and the record says so; where they are
                // Validated nothing changes.
                (Change::Repeated { .. }, Frame::Grant { set_no, .. })
                    if held.is_some_and(|h| h.set_no == set_no) =>
                {
                    log.push(repeated_line(
                        &t.to_string(),
                        &set_no,
                        held.map_or(0, |h| h.lanes),
                        in_probing,
                    ));
                }
                (_, Frame::Close { set_no, .. })
                    if held.is_some_and(|h| h.set_no == set_no) && m.held(&H, &other).is_none() =>
                {
                    log.push(format!("t={t} RELAY_CLOSE: erased set {}", hex(&set_no.0)));
                }
                _ => {}
            }
            self.hub_gets(t, to, ans);
        }
    }

    /// Second `t` of the run.
    fn second(&mut self, t: u64, lost: bool) {
        let (a, b) = (self.a, self.b);
        let ms = t * 1_000;
        if t == 0 {
            let out = self.ma.want(&H, &b, 1, ms);
            self.hub_gets(t, a, out);
        }
        if t == 5 {
            let sets = self.ma.pairs().len();
            self.ma.set_behind(true);
            // `set_behind` sends nothing: it has nothing to send with.
            self.events.push((
                t,
                "A".into(),
                "the notice against A is in force at A: 0 frame(s) of this file sent".into(),
            ));
            assert!(self.ma.pairs().is_empty() && self.ma.marks().is_empty());
            self.a_log.push(format!(
                "t={t} a notice against itself is in force: behind the door; {sets} set(s) \
                 erased with their paths and marks; no RELAY_CLOSE (relay draft 18)"
            ));
            self.events.push((
                t,
                "A to hub".into(),
                format!(
                    "SUSPENSION (the notice against A){}",
                    if lost { ": lost" } else { "" }
                ),
            ));
            if !lost {
                let held = self.h.sets();
                self.w.admitted.remove(&a);
                let out = self.h.recheck(&self.w);
                self.events.push((
                    t,
                    "hub".into(),
                    format!(
                        "acts on the notice: its admit for A is no; {} frame(s); its end of \
                         A's session erased",
                        out.len()
                    ),
                ));
                for (_, f) in &out {
                    if let Frame::Close { set_no, .. } = f
                        && self.h.sets() < held
                    {
                        self.hub_log.push(format!(
                            "t={t} deleted set {} of {}/{}: the working state stops \
                             admitting {} (§7)",
                            hex(&set_no.0),
                            short(&a),
                            short(&b),
                            short(&a)
                        ));
                    }
                }
                self.deliver(t, out, &RustCrypto);
            }
        }
        if t == 6 && lost {
            // B goes on needing the path: an envelope into the set.
            let id = self.mb.held(&H, &a).expect("B's set").ids[0].send_id;
            let env = envelope::wrap(id, &[0x06; 64]);
            let fwd = self
                .h
                .forward(&env, ms, &mut |_| true, &mut |_| Some(1472))
                .expect("the hub forwards it");
            assert_eq!(fwd.to, a);
            assert!(self.ma.inbound(&H, &id).is_none(), "a recv_id A holds");
            self.events.push((
                t,
                "B".into(),
                "an envelope into the set: the hub queued; dropped at A: relay 4/2 (peer) \
                 (a path_id this hub never granted)"
                    .into(),
            ));
            self.b_probing = Some(ms);
            self.b_log.push(format!(
                "t={t} its relayed paths went to Probing (what it sends, its probes among \
                 it, is dropped at A)"
            ));
        }
        let none = |_: &PeerId, _: &PeerId| None;
        let ok = |_: &PeerId| true;
        let out = self.ma.tick(ms, &Lets(true), &none, &ok);
        self.hub_gets(t, a, out);
        let since = self.b_probing;
        let stuck = |_: &PeerId, _: &PeerId| {
            since.map(|s| Stuck {
                since: Some(s),
                worked: true,
            })
        };
        let out = self.mb.tick(ms, &Lets(true), &stuck, &ok);
        for (_, f) in &out {
            if matches!(f, Frame::Open { .. }) {
                let s = since.expect("an open with no path in Probing");
                self.b_log.push(if ms == s {
                    format!(
                        "t={t} a relayed path in Probing (at once: the path was Validated \
                         since its grant and went to Probing): RELAY_OPEN"
                    )
                } else {
                    format!(
                        "t={t} a relayed path in Probing for {} s with its hub path \
                         Validated: RELAY_OPEN",
                        (ms - s) / 1_000
                    )
                });
            }
        }
        self.hub_gets(t, b, out);
        let back = self.h.tick(ms, &self.w);
        self.deliver(t, back, &RustCrypto);
    }
}

/// Relay draft 18's EN37 (the reference's `relay-draft-18` rows.EN37), every field of
/// both cases read and compared with an [`En37`] run to 50 s: the events, the
/// `RELAY_CLOSE`s, B's opens, the frames dropped at a peer and A's counts, the state at
/// the end (A's sets, paths and marks; the hub's set; B's set and wait), every frame
/// with its body, and the three logs line by line. A's relayed paths at the end are the
/// lanes its sets name (the daemon's paths follow them, `relay_sync_paths`).
#[test]
fn en37_replayed_a_machine_behind_the_door_sends_nothing_and_keeps_nothing() {
    let r = ref_row("relay-draft-18", "EN37");
    for name in ["(a)", "(b) the SUSPENSION frame lost"] {
        let case = r.get("cases").get(name);
        let lost = name.contains("lost");
        let mut d = En37::new(case);
        for t in 0..=50 {
            d.second(t, lost);
        }
        assert!(
            d.rec_opens.is_empty(),
            "{name}: opens in the record not sent: {:?}",
            d.rec_opens
        );
        let (a, b) = (d.a, d.b);
        let events: Vec<(u64, String, String)> = case
            .get("events")
            .list()
            .iter()
            .map(|e| {
                let e = e.list();
                (e[0].number(), e[1].text().into(), e[2].text().into())
            })
            .collect();
        assert_eq!(d.events, events, "{name}: the events");
        let closes: Vec<(u64, String, String)> = case
            .get("RELAY_CLOSE frames (t, to, from)")
            .list()
            .iter()
            .map(|c| {
                let c = c.list();
                (c[0].number(), c[1].text().into(), c[2].text().into())
            })
            .collect();
        let ours: Vec<(u64, String, String)> = d
            .frames
            .iter()
            .filter(|f| f.3 == "RELAY_CLOSE")
            .map(|f| {
                (
                    f.0,
                    f.1.clone(),
                    f.2.clone().unwrap_or_else(|| "hub".into()),
                )
            })
            .collect();
        assert_eq!(ours, closes, "{name}: the RELAY_CLOSEs");
        assert_eq!(
            d.b_opens,
            seconds(case.get("B's RELAY_OPENs (s)")),
            "{name}: B's opens"
        );
        let dropped: Vec<(u64, String, String, String)> = case
            .get("frames dropped at a peer")
            .list()
            .iter()
            .map(|x| {
                (
                    x.get("t").number(),
                    x.get("at").text().into(),
                    x.get("frame").text().into(),
                    x.get("why").text().into(),
                )
            })
            .collect();
        assert_eq!(d.dropped, dropped, "{name}: the frames dropped at a peer");
        let Json::Object(counts) = case.get("A's counts") else {
            panic!("A's counts")
        };
        let behind = d.ma.counters().behind_dropped;
        let mut ours: Vec<(String, u64)> = Vec::new();
        if behind > 0 {
            ours.push(("relay 3: a relay frame behind the door".into(), behind));
        }
        let counts: Vec<(String, u64)> = counts
            .iter()
            .map(|(k, v)| (k.clone(), v.number()))
            .collect();
        assert_eq!(ours, counts, "{name}: A's counts");
        let end = case.get("at the end: A's sets, paths, marks").list();
        let paths: u64 =
            d.ma.pairs()
                .iter()
                .filter_map(|(h, p)| d.ma.held(h, p))
                .map(|s| u64::from(s.lanes))
                .sum();
        assert_eq!(
            [d.ma.pairs().len() as u64, paths, d.ma.marks().len() as u64],
            [end[0].number(), end[1].number(), end[2].number()],
            "{name}: A's sets, paths, marks at the end"
        );
        assert_eq!(
            d.h.sets() > 0,
            flag(case.get("at the end: the hub holds the set")),
            "{name}: the hub's set"
        );
        assert_eq!(
            d.mb.held(&H, &a).is_some(),
            flag(case.get("at the end: B holds the set")),
            "{name}: B's set"
        );
        assert_eq!(d.mb.waiting(&H, &a), None, "{name}: B's wait");
        assert!(
            matches!(case.get("at the end: B's wait"), Json::Null),
            "{name}: B's wait in the record"
        );
        let frames: Vec<(u64, String, Option<String>, String, String)> = case
            .get("frames")
            .list()
            .iter()
            .map(|f| {
                assert!(!flag(f.get("lost")), "{name}: a frame lost");
                (
                    f.get("t").number(),
                    f.get("to").text().into(),
                    f.opt("from").map(|x| x.text().to_string()),
                    f.get("frame").text().into(),
                    f.get("body").text().into(),
                )
            })
            .collect();
        assert_eq!(d.frames, frames, "{name}: every frame");
        assert_eq!(d.a_log, texts(case.get("A's log")), "{name}: A's log");
        assert_eq!(d.b_log, texts(case.get("B's log")), "{name}: B's log");
        assert_eq!(
            d.hub_log,
            texts(case.get("hub's log")),
            "{name}: the hub's log"
        );
        assert!(d.ma.held(&H, &b).is_none(), "{name}: A holds no set");
    }
}

/// Relay draft 18's EN38 (the reference's `relay-draft-18` rows.EN38), in the fields this
/// crate decides: A holds the set of EN37's grant (send_id S 42…, recv_id R 43…); a grant
/// with the record's next `set_no` and the record's new ids. A stores it and sends what
/// the record says (nothing); the names its lane sends and receives under (§5) are the
/// record's before and after, and whether each is the new id's; an envelope under the
/// dropped recv_id finds no path, one under the new one does; A's log line by line. The
/// path's number and state after, and K5P's cookie and `small_path` mark under the send
/// name, are the daemon's and K5P's: k5-net's
/// `en38_replayed_through_three_daemons_the_path_and_k5ps_cookie_and_mark` reads them.
#[test]
fn en38_replayed_a_lane_is_kept_only_on_both_ids() {
    let (a, b) = ids();
    let p = RustCrypto;
    let r = ref_row("relay-draft-18", "EN38");
    let (_, _, _, out) = hub_with_ab(1, 1472);
    let g0 = out.iter().find(|(q, _)| *q == a).unwrap().1;
    for name in ["(a) send_id S, recv_id R'", "(b) send_id S', recv_id R"] {
        let case = r.get("cases").get(name);
        let mut log = Vec::new();
        let mut m = Member::new();
        let (c, _) = m.frame(&p, &H, true, &g0, 0, &Lets(true));
        let Change::Stored { set, .. } = c else {
            panic!("{name}: {c:?}")
        };
        log.push(stored_line(0, &set));
        let names = |m: &Member| {
            let held = m.held(&H, &b).expect("A's set");
            let (_, sn) = m.outbound(&p, &H, &b, 0).expect("lane 0");
            let (_, _, rn) = m.inbound(&H, &held.ids[0].recv_id).expect("lane 0");
            (hex(&sn), hex(&rn))
        };
        let ids = |k: &str| {
            let l = case.get(k).list();
            (PathId(l[0].array()), PathId(l[1].array()))
        };
        let (s0, r0) = ids("old ids (send, recv)");
        let (s1, r1) = ids("new ids (send, recv)");
        let held = m.held(&H, &b).unwrap();
        assert_eq!((held.ids[0].send_id, held.ids[0].recv_id), (s0, r0));
        let path = |k: &str| {
            let l = case.get(k).list();
            (l[1].text().to_string(), l[2].text().to_string())
        };
        let before = names(&m);
        assert_eq!(
            before,
            path("the lane's path before (number, send name, recv name)"),
            "{name}: the names before"
        );
        let Frame::Grant {
            req,
            peer,
            lanes,
            size,
            mut ids,
            ..
        } = g0
        else {
            unreachable!()
        };
        ids[0].send_id = s1;
        ids[0].recv_id = r1;
        let set_no = SetNo(case.get("A's set_no").array());
        let g1 = Frame::Grant {
            req,
            peer,
            lanes,
            size,
            set_no,
            ids,
        };
        let (c, back) = m.frame(&p, &H, true, &g1, 2_000, &Lets(true));
        let Change::Stored { set, .. } = c else {
            panic!("{name}: {c:?}")
        };
        log.push(stored_line(2, &set));
        assert_eq!(
            back.len() as u64,
            case.get("A sent").number(),
            "{name}: A sent"
        );
        assert_eq!(m.held(&H, &b).unwrap().set_no, set_no);
        let after = names(&m);
        assert_eq!(
            after,
            path("the lane's path after (number, send name, recv name)"),
            "{name}: the names after"
        );
        assert_eq!(
            after.0 == hex(&name::name(&p, &H, &b, &s1)),
            flag(case.get("the send name is the new send_id's")),
            "{name}: the send name"
        );
        assert_eq!(
            m.inbound(&H, &r1).map(|x| hex(&x.2)) == Some(after.1.clone())
                && (r1 == r0 || after.1 != before.1),
            flag(case.get("the recv name is the new recv_id's")),
            "{name}: the recv name"
        );
        let env = case.get("envelopes");
        if let Some(d) = env.opt("under the dropped id") {
            assert_ne!(r0, r1, "{name}: a recv_id dropped");
            assert!(d.text().starts_with("dropped"), "{name}: {d:?}");
            assert!(m.inbound(&H, &r0).is_none(), "{name}: R dropped");
        }
        assert_eq!(env.get("under the new recv_id").text(), "taken");
        assert!(m.inbound(&H, &r1).is_some(), "{name}: the new recv_id");
        // The record's line for the old path's removal is the daemon's and K5P's: this
        // crate holds no `small_path` mark and no cookie, so it cannot truthfully write
        // it. Relay draft 20 (EN40); k5-net's
        // `en38_replayed_through_three_daemons_the_path_and_k5ps_cookie_and_mark` checks
        // it. Left out by its exact text, and every other line compared.
        let recorded: Vec<String> = texts(case.get("A's log"))
            .into_iter()
            .filter(|l| l != EN40_REMOVED)
            .collect();
        assert_eq!(log, recorded, "{name}: A's log, without the daemon's line");
    }
}

/// Relay draft 20 (EN40): the line relay-draft-18's EN38 records when the old path goes,
/// in the step of the grant.
const EN40_REMOVED: &str =
    "t=2 path 1 removed: the small_path mark under its send name forgotten; the cookie kept";

/// A's view in relay drafts 21 and 22 (EN37 (c), EN41): its relayed lease for B holds
/// while `lease`; a notice against A itself is in force while `behind` (its own `admit`
/// for every member that is not a hub is then no, Control §6.4).
#[derive(Clone, Copy)]
struct AView {
    lease: bool,
    behind: bool,
}
impl MemberView for AView {
    fn relayed_ok(&self, _: &PeerId) -> bool {
        self.lease && !self.behind
    }
    fn admitted(&self, _: &PeerId) -> bool {
        !self.behind
    }
    fn relayed_lease(&self, _: &PeerId) -> bool {
        self.lease
    }
    fn lease_out_only(&self, _: &PeerId) -> bool {
        !self.lease && !self.behind
    }
}

/// One step of A's as the records list them: `(t, step, sets (peer), paths, marks (peer),
/// behind the door)`; the last only in relay draft 21's record.
type Step = (
    u64,
    String,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Option<bool>,
);

/// Relay drafts 21 and 22 (the reference's `relay-draft-21` EN37 (c) and `relay-draft-22`
/// EN41) on a real hub and two real members, by the second, in the reference's order
/// (`k5pref.relayclock`): the record's steps by hand, in its order, each followed by A's
/// sets, paths and marks; then the hub's frames delivered, the members' timers (A, then
/// B), the hub's, the relayed paths' probes (a path is Validated when both members and
/// the hub hold its set: the record's world), and "the end of the second". What a member
/// sends the hub is taken by it at once; what the hub sends is delivered after the
/// steps of that second. A needs B as the daemon does (`relay_want`): it calls
/// [`Member::want`] only while its own `admit` on a relayed path is yes. Every change of
/// A's state is the daemon's `relay_recheck` ([`recheck`]: the closes, the wants
/// forgotten, the marks' step).
struct Draft22 {
    a: PeerId,
    b: PeerId,
    h: Hub,
    rng: Fixed,
    w: World,
    ma: Member,
    mb: Member,
    lease: bool,
    behind: bool,
    /// The hub's end of A's session counts (K5P §8.4): a normal one alive there.
    counting: bool,
    /// The record's steps carry "behind the door" (relay draft 21).
    with_behind: bool,
    /// The record's step for a K5P session given to the relay layer says whether A held
    /// none that counts and what it sent (relay draft 22).
    long_session: bool,
    flight: Vec<(PeerId, Frame)>,
    /// Each set the hub made: `(opener, other)`, for its log.
    opener: HashMap<SetNo, (PeerId, PeerId)>,
    /// `(member, other, lane, set_no)` of the relayed paths Validated.
    validated: HashSet<(PeerId, PeerId, u8, SetNo)>,
    /// When each member stored the set it holds (s).
    granted_at: HashMap<PeerId, u64>,
    steps: Vec<Step>,
    frames: Vec<(u64, String, String, String)>,
    dropped: Vec<(u64, String, String)>,
    packets: Vec<(u64, Vec<String>, String)>,
    a_log: Vec<String>,
    b_log: Vec<String>,
    hub_log: Vec<String>,
}

/// What became of a packet A was given for B with no set for the pair: the record's
/// words up to the world's clause, which the two records word differently.
const NO_PATH: &str =
    "not sent: A holds no path to B (A holds no set for the pair as it is given the packet; ";

impl Draft22 {
    fn new(with_behind: bool, long_session: bool) -> Draft22 {
        let (a, b) = ids();
        let (h, rng) = fixed_hub(hub::Config::default());
        Draft22 {
            a,
            b,
            h,
            rng,
            w: World::of(&[a, b], 1472),
            ma: Member::new(),
            mb: Member::new(),
            lease: false,
            behind: false,
            counting: true,
            with_behind,
            long_session,
            flight: Vec::new(),
            opener: HashMap::new(),
            validated: HashSet::new(),
            granted_at: HashMap::new(),
            steps: Vec::new(),
            frames: Vec::new(),
            dropped: Vec::new(),
            packets: Vec::new(),
            a_log: Vec::new(),
            b_log: Vec::new(),
            hub_log: Vec::new(),
        }
    }

    fn view(&self) -> AView {
        AView {
            lease: self.lease,
            behind: self.behind,
        }
    }

    fn who(&self, p: &PeerId) -> &'static str {
        if *p == self.a {
            "A"
        } else if *p == self.b {
            "B"
        } else {
            panic!("a peer of neither name")
        }
    }

    /// A's relayed paths: `(other, lane, Validated)` for each lane of each set it holds.
    fn paths_of(&self, me: PeerId) -> Vec<(PeerId, u8, bool)> {
        let m = if me == self.a { &self.ma } else { &self.mb };
        let mut out = Vec::new();
        for (hub, other) in m.pairs() {
            let s = m.held(&hub, &other).expect("a pair it holds");
            for l in 0..s.lanes {
                out.push((other, l, self.validated.contains(&(me, other, l, s.set_no))));
            }
        }
        out
    }

    fn snap(&mut self, t: u64, step: String) {
        let mut sets: Vec<String> = self.ma.pairs().iter().map(|(_, p)| short(p)).collect();
        sets.sort();
        let mut paths: Vec<String> = self
            .paths_of(self.a)
            .iter()
            .map(|(p, l, v)| {
                format!(
                    "{} lane {l}: {}",
                    short(p),
                    if *v { "Validated" } else { "Probing" }
                )
            })
            .collect();
        paths.sort();
        let mut marks: Vec<String> = self.ma.marks().iter().map(|(_, p)| short(p)).collect();
        marks.sort();
        let behind = self.with_behind.then_some(self.behind);
        self.steps.push((t, step, sets, paths, marks, behind));
    }

    /// The hub takes what `from` sent at second `t`; its answers wait for the delivery.
    fn hub_takes(&mut self, t: u64, from: PeerId, out: Vec<(PeerId, Frame)>) {
        for (hub, f) in out {
            assert_eq!(hub, H, "a frame to another hub");
            let who = self.who(&from);
            self.frames
                .push((t, "hub".into(), who.into(), kind(&f).into()));
            let before = self.h.sets();
            let back = self
                .h
                .frame(&from, true, &f, t * 1_000, &self.w, &mut self.rng);
            match f {
                Frame::Open { peer, .. } if self.h.sets() > before => {
                    let (set_no, lanes) = self.h.set_of(&from, &peer).expect("the set made");
                    let size = back
                        .iter()
                        .find_map(|(_, g)| match g {
                            Frame::Grant { size, .. } => Some(*size),
                            _ => None,
                        })
                        .expect("its grant");
                    self.opener.insert(set_no, (from, peer));
                    self.hub_log.push(format!(
                        "t={t} made set {}, {lanes} lane(s), size {size}",
                        hex(&set_no.0)
                    ));
                }
                Frame::Close { set_no, .. } if self.h.sets() < before => {
                    let (o, p) = self.opener[&set_no];
                    self.hub_log.push(format!(
                        "t={t} deleted set {} of {}/{}: RELAY_CLOSE from a peer",
                        hex(&set_no.0),
                        short(&o),
                        short(&p)
                    ));
                }
                _ => {}
            }
            self.hub_sends(t, back);
        }
    }

    fn hub_sends(&mut self, t: u64, back: Vec<(PeerId, Frame)>) {
        for (to, g) in back {
            let who = self.who(&to);
            self.frames
                .push((t, who.into(), "hub".into(), kind(&g).into()));
            self.flight.push((to, g));
        }
    }

    /// The hub's frames delivered at second `t`, and all they lead to.
    fn deliver(&mut self, t: u64) {
        while !self.flight.is_empty() {
            let (to, f) = self.flight.remove(0);
            let at_a = to == self.a;
            let other = if at_a { self.b } else { self.a };
            let view = self.view();
            let who = self.who(&to);
            let (m, log): (&mut Member, &mut Vec<String>) = if at_a {
                (&mut self.ma, &mut self.a_log)
            } else {
                (&mut self.mb, &mut self.b_log)
            };
            let before = m.counters();
            let held = m.held(&H, &other);
            let (c, ans) = if at_a {
                m.frame(&RustCrypto, &H, true, &f, t * 1_000, &view)
            } else {
                m.frame(&RustCrypto, &H, true, &f, t * 1_000, &Lets(true))
            };
            let after = m.counters();
            if after.behind_dropped > before.behind_dropped {
                self.dropped.push((t, who.into(), kind(&f).into()));
            }
            match (c, f) {
                (Change::Stored { set, .. }, _) => {
                    log.push(stored_line(t, &set));
                    self.granted_at.insert(to, t);
                }
                (_, Frame::Grant { set_no, peer, .. })
                    if after.grant_closed > before.grant_closed =>
                {
                    if after.marked > before.marked {
                        log.push(format!(
                            "t={t} grant for set {} closed only because its relayed lease for {} \
                             is out: marked (relay draft 14)",
                            hex(&set_no.0),
                            short(&peer)
                        ));
                    }
                    log.push(format!(
                        "t={t} grant for set {} refused (admit, policy or size): RELAY_CLOSE, \
                         nothing kept",
                        hex(&set_no.0)
                    ));
                }
                // This replay follows no path's state: a grant that repeats here comes
                // while the set's paths are Validated (relay draft 27 has other words for
                // one that finds a path in Probing, and the comparison with the record
                // below would show it).
                (Change::Repeated { .. }, Frame::Grant { set_no, .. })
                    if held.is_some_and(|h| h.set_no == set_no) =>
                {
                    log.push(repeated_line(
                        &t.to_string(),
                        &set_no,
                        held.map_or(0, |h| h.lanes),
                        false,
                    ));
                }
                (Change::Erased { .. }, Frame::Close { set_no, .. }) => {
                    log.push(format!("t={t} RELAY_CLOSE: erased set {}", hex(&set_no.0)));
                    if after.closed_unkept > before.closed_unkept {
                        let (until, _) = m.waiting(&H, &other).expect("its wait");
                        log.push(format!(
                            "t={t} that set was closed {} s after its grant: no RELAY_OPEN for \
                             the pair before t={}",
                            t - self.granted_at[&to],
                            until / 1_000
                        ));
                    }
                }
                _ => {}
            }
            self.hub_takes(t, to, ans);
        }
    }

    /// A step of the record's, by its words, at second `t`: what it does, and the words
    /// this run gives it (the record's own, with the counts this run made).
    fn act(&mut self, t: u64, step: &str) -> String {
        let (a, b) = (self.a, self.b);
        let ms = t * 1_000;
        if step == "B opens" {
            let out = self.mb.want(&H, &a, 1, ms);
            self.hub_takes(t, b, out);
            return step.into();
        }
        if step == "B needs the path no more" {
            self.mb.unwant(&H, &a);
            return step.into();
        }
        if step == "A is given a packet for B" {
            let view = self.view();
            let mut sent = Vec::new();
            if self.ma.held(&H, &b).is_none() {
                if view.relayed_ok(&b) {
                    let out = self.ma.want(&H, &b, 1, ms);
                    sent = out.iter().map(|(_, f)| kind(f).to_string()).collect();
                    self.hub_takes(t, a, out);
                } else {
                    self.a_log.push(format!(
                        "t={t} a need for {} while its own admit on a relayed path for it is \
                         {}: no want, no RELAY_OPEN (§3)",
                        short(&b),
                        if view.admitted(&b) {
                            "control-only"
                        } else {
                            "no"
                        }
                    ));
                }
            }
            let lane0 = self
                .paths_of(a)
                .iter()
                .find(|(p, l, _)| *p == b && *l == 0)
                .copied();
            let fate = match lane0 {
                Some((_, _, true)) => "sent on the relayed path",
                Some(_) => "not sent: the relayed path is not yet Validated (relay §1)",
                None => NO_PATH,
            };
            self.packets.push((t, sent, fate.into()));
            return step.into();
        }
        if step.starts_with("the notice is in force at A") {
            let sets = self.ma.pairs().len();
            self.behind = true;
            self.ma.set_behind(true);
            let view = self.view();
            let out = recheck(&mut self.ma, &view, ms);
            let n = out.len();
            self.a_log.push(format!(
                "t={t} a notice against itself is in force: behind the door; {sets} set(s) erased \
                 with their paths and marks; no RELAY_CLOSE (relay draft 18)"
            ));
            self.hub_takes(t, a, out);
            // H acts on the notice in that step: its admit for A is no, and its end of A's
            // session is erased.
            self.w.admitted.remove(&a);
            self.counting = false;
            let back = self.h.recheck(&self.w);
            self.hub_sends(t, back);
            return format!(
                "the notice is in force at A ({n} frame(s) of this file from A); H acts on it"
            );
        }
        if step == "the entry that ends the suspension, at A, B and H" {
            self.behind = false;
            self.ma.set_behind(false);
            self.a_log.push(format!(
                "t={t} the notice against itself ended: it holds no set; it opens at its next need"
            ));
            self.w.admitted.insert(a);
            let view = self.view();
            let out = recheck(&mut self.ma, &view, ms);
            self.hub_takes(t, a, out);
            return step.into();
        }
        if step == "A's session with H is lost" {
            self.counting = false;
            return step.into();
        }
        if step.starts_with("A's relayed lease for B holds again") {
            self.lease = true;
            let view = self.view();
            let out = recheck(&mut self.ma, &view, ms);
            let n = out.len();
            self.a_log.push(format!(
                "t={t} its relayed lease for {} holds again: RELAY_OPEN to {n} marked hub(s) \
                 (relay draft 14)",
                short(&b)
            ));
            self.hub_takes(t, a, out);
            return format!("A's relayed lease for B holds again ({n} RELAY_OPEN)");
        }
        if let Some(rest) = step.strip_prefix("A's K5P session ") {
            // "<index> with H (<kind>, Established at <t> s) given to the relay layer..."
            let index = rest.split(' ').next().expect("an index");
            let inner = &rest[rest.find('(').expect("(") + 1..rest.find(')').expect(")")];
            let (kind, est) = inner.split_once(", ").expect("kind, Established at");
            let mut n = 0;
            let had = self.counting;
            if kind == "normal" {
                let view = self.view();
                let out = self.ma.hub_session(&H, had, ms, &view);
                n = out.len();
                if had {
                    self.a_log.push(format!(
                        "t={t} a session with hub {} Established (a rekey): no RELAY_OPEN",
                        short(&H)
                    ));
                } else if !self.behind {
                    self.a_log.push(format!(
                        "t={t} a session with hub {} Established after a gap: RELAY_OPEN for {n} \
                         pair(s)",
                        short(&H)
                    ));
                }
                self.counting = true;
                self.hub_takes(t, a, out);
            }
            let mut words =
                format!("A's K5P session {index} with H ({kind}, {est}) given to the relay layer");
            if self.long_session {
                let none = if had { "False" } else { "True" };
                words.push_str(&format!(
                    ": A held none that counts: {none}; {n} RELAY_OPEN"
                ));
            }
            return words;
        }
        panic!("a step this run does not know: {step:?}");
    }

    /// The end of second `t`: delivery, the members' timers, the hub's, the probes.
    fn end(&mut self, t: u64) {
        let ms = t * 1_000;
        self.deliver(t);
        let none = |_: &PeerId, _: &PeerId| None;
        let ok = |_: &PeerId| true;
        let view = self.view();
        let out = self.ma.tick(ms, &view, &none, &ok);
        self.hub_takes(t, self.a, out);
        let out = self.mb.tick(ms, &Lets(true), &none, &ok);
        self.hub_takes(t, self.b, out);
        self.deliver(t);
        let back = self.h.tick(ms, &self.w);
        self.hub_sends(t, back);
        self.deliver(t);
        for me in [self.a, self.b] {
            let other = if me == self.a { self.b } else { self.a };
            let (mine, theirs) = if me == self.a {
                (&self.ma, &self.mb)
            } else {
                (&self.mb, &self.ma)
            };
            let Some(s) = mine.held(&H, &other) else {
                continue;
            };
            let both = theirs.held(&H, &me).is_some_and(|x| x.set_no == s.set_no)
                && self.h.set_of(&me, &other).is_some_and(|x| x.0 == s.set_no);
            for l in 0..s.lanes {
                if both && self.validated.insert((me, other, l, s.set_no)) {
                    let line = format!(
                        "t={t} relayed path to {} lane {l} Validated (its probe answered)",
                        short(&other)
                    );
                    if me == self.a {
                        self.a_log.push(line);
                    } else {
                        self.b_log.push(line);
                    }
                }
            }
        }
        self.snap(t, "the end of the second".into());
    }
}

/// A record's case of relay draft 21 or 22 run by [`Draft22`] and compared, every field
/// but the K5P part (its inputs, the sessions' times, are in the steps' words): A's
/// sets, paths and marks after every step, with the step's words; the relay frames; the
/// frames dropped at a peer; each packet A was given for B, what it caused and what
/// became of it; the state at the end; and the three logs line by line.
fn replay_draft22(name: &str, case: &Json, with_behind: bool, long_session: bool) {
    let Json::Object(fields) = case else {
        panic!("{name}: not an object")
    };
    let (_, rec_steps) = fields
        .iter()
        .find(|(k, _)| k.starts_with("A's sets, paths and marks after every step"))
        .unwrap_or_else(|| panic!("{name}: no steps"));
    let rec_steps: Vec<Step> = rec_steps
        .list()
        .iter()
        .map(|s| {
            let s = s.list();
            (
                s[0].number(),
                s[1].text().into(),
                texts(&s[2]),
                texts(&s[3]),
                texts(&s[4]),
                s.get(5).map(flag),
            )
        })
        .collect();
    let mut d = Draft22::new(with_behind, long_session);
    let last = rec_steps.iter().map(|s| s.0).max().expect("steps");
    for t in 0..=last {
        let by_hand: Vec<String> = rec_steps
            .iter()
            .filter(|s| s.0 == t && s.1 != "the end of the second")
            .map(|s| s.1.clone())
            .collect();
        for step in by_hand {
            let words = d.act(t, &step);
            d.snap(t, words);
        }
        d.end(t);
    }
    assert_eq!(d.steps, rec_steps, "{name}: A's steps");
    let frames: Vec<(u64, String, String, String)> = case
        .get("relay frames (t, to, from, frame, lost, dropped at the hub)")
        .list()
        .iter()
        .map(|f| {
            let f = f.list();
            assert!(!flag(&f[4]), "{name}: a frame lost: {f:?}");
            assert!(
                matches!(f[5], Json::Null),
                "{name}: dropped at the hub: {f:?}"
            );
            (
                f[0].number(),
                f[1].text().into(),
                f[2].text().into(),
                f[3].text().into(),
            )
        })
        .collect();
    assert_eq!(d.frames, frames, "{name}: the relay frames");
    assert!(
        case.get("relay frames dropped at a peer").list().is_empty() && d.dropped.is_empty(),
        "{name}: frames dropped at a peer: {:?}",
        d.dropped
    );
    let packets = case
        .get("each packet A was given for B (t, frames it caused, what became of it)")
        .list();
    assert_eq!(d.packets.len(), packets.len(), "{name}: the packets");
    for ((t, sent, fate), p) in d.packets.iter().zip(packets) {
        let p = p.list();
        assert_eq!(
            (*t, sent.clone()),
            (p[0].number(), texts(&p[1])),
            "{name}: the packet at {t}"
        );
        let theirs = p[2].text();
        if fate == NO_PATH {
            assert!(theirs.starts_with(NO_PATH), "{name}: at {t}: {theirs:?}");
        } else {
            assert_eq!(fate, theirs, "{name}: what became of the packet at {t}");
        }
    }
    assert_eq!(
        d.h.set_of(&d.a, &d.b).is_some(),
        flag(case.get("at the end: the hub holds a set for A and B")),
        "{name}: the hub's set"
    );
    assert_eq!(
        d.ma.held(&H, &d.b).is_some(),
        flag(case.get("at the end: A holds the set")),
        "{name}: A's set"
    );
    assert_eq!(
        d.mb.held(&H, &d.a).is_some(),
        flag(case.get("at the end: B holds the set")),
        "{name}: B's set"
    );
    assert_eq!(d.a_log, texts(case.get("A's relay log")), "{name}: A's log");
    assert_eq!(d.b_log, texts(case.get("B's relay log")), "{name}: B's log");
    assert_eq!(
        d.hub_log,
        texts(case.get("hub's relay log")),
        "{name}: the hub's log"
    );
}

/// Relay draft 22's EN41 (the reference's `relay-draft-22` rows.EN41), its three cases:
/// A's relayed lease for B out, a packet for B every second; (b) a session with H after a
/// gap; (c) the lease back at 30 s. A needs no relayed path while the lease is out and
/// sends nothing, nor on the new session; at the lease's return it holds no mark and
/// sends nothing; at its next packet it opens at once, and that set is kept.
#[test]
fn en41_replayed_a_peer_whose_relayed_lease_is_out_asks_for_nothing() {
    let r = ref_row("relay-draft-22", "EN41");
    let Json::Object(cases) = r.get("cases") else {
        panic!("cases")
    };
    assert_eq!(cases.len(), 3, "EN41's three cases");
    for (name, case) in cases {
        replay_draft22(name, case, false, true);
    }
}

/// Relay draft 21's EN37 (c) (the reference's `relay-draft-21` rows."EN37 (c)"): A holds
/// a mark from 0 s; a notice against A itself at 5 s erases it, with no `RELAY_CLOSE`; the
/// packets of 6 s to 29 s make no want and no frame; the sessions of 31 s and 36 s open
/// nothing; the lease's return at 40 s finds no mark; the packet at 50 s opens at once,
/// and that set is kept.
#[test]
fn en37_c_replayed_a_machine_suspended_itself_opens_nothing_behind_the_door() {
    let r = ref_row("relay-draft-21", "EN37 (c)");
    let Json::Object(cases) = r.get("cases") else {
        panic!("cases")
    };
    assert_eq!(cases.len(), 1, "EN37 (c)'s one case");
    for (name, case) in cases {
        replay_draft22(name, case, true, false);
    }
}

// ---- Relay gap 1, the crate's part: rows of `relay-group-c` and `relay-audit-rows`
// (`spec/vectors/`) read here byte for byte, from the frames each record gives by hand and
// its stated values, the hub fed §9's fixed randomness.

/// Row `id` of `spec/vectors/{file}.json`.
fn spec_row(file: &str, id: &str) -> Json {
    vector(file)
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id} in {file}"))
        .clone()
}

/// The frames a record gives by hand (`input: frames given by hand`) as given: when, by
/// whom, the `ctype` and the body.
fn by_hand_raw(row: &Json) -> Vec<(u64, PeerId, u8, Vec<u8>)> {
    row.get("input: frames given by hand")
        .list()
        .iter()
        .map(|f| {
            let at = f
                .get("at (s)")
                .text()
                .parse::<f64>()
                .unwrap_or_else(|_| panic!("at (s): {}", f.get("at (s)").text()));
            let by: PeerId = unhex(f.get("by").text()).try_into().unwrap();
            let c = f.get("ctype").text().split_whitespace().next().unwrap();
            let ctype = u8::from_str_radix(c.trim_start_matches("0x"), 16).unwrap();
            (
                (at * 1_000.0).round() as u64,
                by,
                ctype,
                unhex(f.get("body (hex)").text()),
            )
        })
        .collect()
}

/// The same, each a relay frame read from its body and written again to the same bytes.
fn by_hand(row: &Json) -> Vec<(u64, PeerId, Frame)> {
    by_hand_raw(row)
        .into_iter()
        .map(|(at, by, ctype, body)| (at, by, frame(ctype, &body)))
        .collect()
}

/// R3.35 (§3: `RELAY_CLOSE` applies only to the set whose `set_no` it carries; any other
/// is ignored, at the hub as at a peer). A's opens for one lane at 0 and two at 2 (the set
/// replaced: `44444444 45444444`); A's close naming the old set at 3 is ignored, the set
/// kept and nothing sent; its close naming the new set at 4 deletes it and the hub sends
/// B `RELAY_CLOSE`, byte for byte.
#[test]
fn r3_35_a_close_applies_only_to_the_set_it_names() {
    let row = spec_row("relay-group-c", "R3.35");
    let frames = by_hand(&row);
    let (a, b) = (frames[0].1, frames[0].2);
    let Frame::Open { peer: b, .. } = b else {
        panic!("the first frame is an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let mut outs = Vec::new();
    let mut kept = None;
    for (k, (at, by, f)) in frames.iter().enumerate() {
        outs.push(h.frame(by, true, f, *at, &w, &mut rng));
        if k == 2 {
            kept = h.set_of(&a, &b).map(|(n, _)| hex(&n.0));
        }
    }
    // "ignored; set 4444444445444444 kept"
    let first = row.get("first_close").text();
    let named = first
        .split_whitespace()
        .find(|t| t.len() == 16 && t.chars().all(|c| c.is_ascii_hexdigit()))
        .expect("the set the row says is kept");
    assert!(first.starts_with("ignored"), "{first}");
    assert_eq!(
        kept.as_deref(),
        Some(named),
        "the set kept after the first close"
    );
    let set = |h: &Hub| h.set_of(&a, &b).map(|(n, _)| hex(&n.0));
    assert_eq!(
        outs[2],
        Vec::new(),
        "the close of the old set: nothing sent"
    );
    let want: Vec<(String, String)> = row
        .get("second_close")
        .list()
        .iter()
        .map(|c| {
            (
                c.get("to").text().to_string(),
                c.get("body").text().to_string(),
            )
        })
        .collect();
    let got: Vec<(String, String)> = outs[3]
        .iter()
        .map(|(to, f)| (hex(&to[..4]), hex(&f.encode())))
        .collect();
    assert_eq!(got, want, "the close of the new set: RELAY_CLOSE to B");
    for c in row.get("second_close").list() {
        assert_eq!(c.get("frame").text(), "RELAY_CLOSE");
    }
    assert_eq!(set(&h), None, "deleted");
}

/// R3.32 (§3: another `set_no` whose first 4 bytes are the set's and whose counter is not
/// larger is an old grant arriving late, and ignored). The hub (fixed randomness) grants
/// A's open at 0 and replaces the set at A's open for 2 lanes at 2 (`44444444 45444444`);
/// the first grant reaches A again at 3, late, and is ignored, the set kept with its ids;
/// at 4 a grant from another hub process (`51515151 00000000`: other first bytes, a
/// smaller counter) replaces it. The late grant is the hub's own first grant, byte for
/// byte.
#[test]
fn r3_32_an_old_grant_arriving_late_is_ignored_another_process_replaces() {
    let p = RustCrypto;
    let row = spec_row("relay-group-c", "R3.32");
    let frames = by_hand(&row);
    let a = frames[0].1;
    let Frame::Open { peer: b, .. } = frames[0].2 else {
        panic!("the first frame is an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let mut to_a = Vec::new();
    for (at, by, f) in frames.iter().filter(|x| x.1 == a) {
        let out = h.frame(by, true, f, *at, &w, &mut rng);
        to_a.extend(
            out.into_iter()
                .filter(|(to, _)| *to == a)
                .map(|(_, f)| (*at, f)),
        );
    }
    assert_eq!(to_a.len(), 2, "a grant to A for each open");
    assert_eq!(
        hex(&to_a[0].1.encode()),
        row.get("late_grant").text(),
        "the late grant is the hub's first"
    );
    let hub = frames
        .iter()
        .find(|x| x.1 != a)
        .map(|x| x.1)
        .expect("the hub's frame");
    let mut m = Member::new();
    for (at, g) in &to_a {
        m.frame(&p, &hub, true, g, *at, &Lets(true));
    }
    let before = m.held(&hub, &b).expect("A holds the replacement");
    let late = frame(0x39, &unhex(row.get("late_grant").text()));
    m.frame(&p, &hub, true, &late, 3_000, &Lets(true));
    let after = m.held(&hub, &b).expect("A holds a set");
    assert_eq!(hex(&after.set_no.0), row.get("held_after_it").text());
    assert_eq!(
        after.ids, before.ids,
        "kept with its ids (and so its paths)"
    );
    let (at, by, other) = frames.iter().find(|x| x.1 == hub).expect("by hand");
    assert_eq!(hex(&other.encode()), row.get("other_process").text());
    m.frame(&p, by, true, other, *at, &Lets(true));
    let last = m.held(&hub, &b).expect("A holds a set");
    assert_eq!(hex(&last.set_no.0), row.get("held_after_that").text());
}

/// R5.2 (§5: at the sender, the cookie and the `small_path` mark are kept for the name of
/// the relayed path, under its `send_id`). A's set with B for 2 lanes (`send_id`s `42…` and
/// `45…`): each lane's name at A, byte for byte. The two share their first 8 bytes (the
/// pair) and differ in the rest, and neither is B's own address, so a cookie and a mark
/// kept under lane 0's name are not found under lane 1's or B's. (The record's lookups are
/// of K5P's own store, keyed by the 16 bytes it is given: k5-p's; this crate makes the
/// names it is given.)
#[test]
fn r5_2_each_lanes_name_keys_its_own_cookie_and_mark() {
    let p = RustCrypto;
    let row = spec_row("relay-group-c", "R5.2");
    let frames = by_hand(&row);
    let (at, a, open) = frames[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let out = h.frame(&a, true, &open, at, &w, &mut rng);
    let Some((_, Frame::Grant { ids, lanes, .. })) = out.iter().find(|(to, _)| *to == a) else {
        panic!("a grant to A: {out:?}")
    };
    assert_eq!(*lanes, 2);
    let names = row.get("names");
    let lane = |l: usize| name::name(&p, &H, &b, &ids[l].send_id);
    assert_eq!(hex(&lane(0)), names.get("lane 0").text());
    assert_eq!(hex(&lane(1)), names.get("lane 1").text());
    assert_eq!(lane(0)[..8], lane(1)[..8], "the same pair");
    assert_ne!(lane(0), lane(1));
    let lookups = row.get("lookups");
    assert!(matches!(
        lookups.get("cookie for lane 1's name"),
        Json::Null
    ));
    assert!(matches!(
        lookups.get("small for lane 1's name"),
        Json::Bool(false)
    ));
}

/// R5.11 (§5: the hub confirms the legs' sizes itself; each leg starts at 1232; a grant
/// made before its probes finish carries a smaller figure, and `RELAY_SIZE` follows). The
/// set is granted at 0 with both legs at 1232; then, second by second, the legs the hub
/// has confirmed (as the record's lines give them) and what it sends: the grant carries
/// 1232; `RELAY_SIZE 1408` to both at 1 s, when both legs are at 1440; nothing else, A's
/// leg reaching 1472 but B's staying at 1440. (How the hub's own probes confirm each leg
/// is the path manager's, read by its own tests; the sizes here are the record's.)
#[test]
fn r5_11_the_grant_carries_the_floor_and_relay_size_follows_the_legs() {
    let row = spec_row("relay-group-c", "R5.11");
    let frames = by_hand(&row);
    let (at, a, open) = frames[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let mut w = World::of(&[a, b], 1232);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let out = h.frame(&a, true, &open, at, &w, &mut rng);
    for (_, f) in &out {
        let Frame::Grant { size, .. } = f else {
            panic!("grants: {out:?}")
        };
        assert_eq!(u64::from(*size), row.get("grant_size").number());
    }
    for s in row.get("seconds").list() {
        let t = s.get("t (ms)").number();
        let legs = s.get("legs (A, B)").list();
        w.size.insert(a, legs[0].number() as u16);
        w.size.insert(b, legs[1].number() as u16);
        let sent: Vec<String> = h
            .tick(t, &w)
            .iter()
            .map(|(_, f)| match f {
                Frame::Size { size, .. } => format!("RELAY_SIZE {size}"),
                other => panic!("at {t} ms: {other:?}"),
            })
            .collect();
        let want: Vec<String> = s
            .get("sent")
            .list()
            .iter()
            .map(|x| x.text().to_string())
            .collect();
        assert_eq!(sent, want, "at {t} ms");
    }
}

/// R0.1 and R4.10 (§0: a hub opens nothing, and a relayed packet changes only counters and
/// one timestamp; §4: the hub reads nothing past byte 10, keeps no copy and sends nothing
/// back). A's envelope of 74 bytes under `42…` and its 572 variants (each byte from 10 to
/// 73 with its bits flipped, and every other value of byte 10, the inner packet's type,
/// and of the last byte), each given at 1 s to a hub in the same state (A and B's set
/// opened at 0, fixed randomness): every one is forwarded once to B, with nothing for A,
/// and the hub's sets and counters after it are the same for every one. (The datagram the
/// hub forwards is the one it was given, here and in the data loop, which sends those
/// bytes; the record's SHA-256 of all 573 in order needs a SHA-256 this workspace has not
/// taken in, so the count and the sameness are checked instead.)
#[test]
fn r0_1_r4_10_the_hub_reads_nothing_past_the_envelope() {
    let row = spec_row("relay-audit-rows", "R0.1-R4.10");
    let frames = by_hand(&row);
    let (at, a, open) = frames[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let base = unhex(row.get("envelope").text());
    assert_eq!(base.len(), 74);
    let mut all = vec![base.clone()];
    for i in 10..74 {
        let mut v = base.clone();
        v[i] ^= 0xFF;
        all.push(v);
    }
    for i in [10, 73] {
        for x in 0..=255u8 {
            if x != base[i] && x != base[i] ^ 0xFF {
                let mut v = base.clone();
                v[i] = x;
                all.push(v);
            }
        }
    }
    assert_eq!(all.len() as u64 - 1, row.get("variants").number());
    let w = World::of(&[a, b], 1472);
    let mut after = None;
    for d in &all {
        let (mut h, mut rng) = fixed_hub(hub::Config::default());
        h.frame(&a, true, &open, at, &w, &mut rng);
        let f = h
            .forward(d, 1_000, &mut |q| *q == a, &mut |_| Some(1472))
            .unwrap_or_else(|e| panic!("{}: {e:?}", hex(d)));
        assert_eq!((f.from, f.to), (a, b), "to B, from A");
        let state = format!("{:?} {:?}", h.counters(), h.set_list());
        match &after {
            None => after = Some(state),
            Some(s) => assert_eq!(&state, s, "the hub's state after {}", hex(d)),
        }
    }
    assert!(
        row.get("observed")
            .text()
            .starts_with("all 573 forwarded once to B unchanged")
    );
}

/// The frames of `out`, each as the record lists them: the first 4 bytes of the peer it
/// goes to, and its body.
fn sent(out: &[(PeerId, Frame)]) -> Vec<(String, String)> {
    out.iter()
        .map(|(to, f)| (hex(&to[..4]), hex(&f.encode())))
        .collect()
}

/// A record's list of frames sent: `to` and `body` of each.
fn listed(j: &Json) -> Vec<(String, String)> {
    j.list()
        .iter()
        .map(|c| {
            (
                c.get("to").text().to_string(),
                c.get("body").text().to_string(),
            )
        })
        .collect()
}

/// R2.6 (§2: a machine whose device key is replaced has a new `peer_id`; every set naming
/// the old one dies by §7's first row, and the new one opens its own). A and B's set from
/// A's open at 0; at 2 the working state no longer admits A's old `peer_id` (its key
/// replaced): the set dies in that step, `RELAY_CLOSE` to B; at 2.5 an envelope under `42…`
/// from A's address is dropped at step 2; at 3 the new `peer_id` opens to B, and its set
/// has fresh ids and the next `set_no`, granted to both, byte for byte.
#[test]
fn r2_6_a_replaced_key_ends_the_old_sets_and_the_new_peer_id_opens_its_own() {
    let row = spec_row("relay-audit-rows", "R2.6");
    let frames = by_hand(&row);
    let (at, a, open) = frames[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let (at2, a2, open2) = frames[1];
    let mut w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    h.frame(&a, true, &open, at, &w, &mut rng);
    w.admitted.remove(&a);
    w.any.remove(&a);
    w.admitted.insert(a2);
    w.lanes.insert(a2, 4);
    w.any.insert(a2);
    w.size.insert(a2, 1472);
    assert_eq!(sent(&h.recheck(&w)), listed(row.get("at_the_change")));
    assert!(
        h.set_of(&a, &b).is_none(),
        "{}",
        row.get("B_after_the_close").text()
    );
    let e = h
        .forward(
            &env_of(0x42, 74),
            2_500,
            &mut |q| *q == a || *q == a2,
            &mut |_| Some(1472),
        )
        .unwrap_err();
    assert!(
        row.get("envelope_under_the_old_id")
            .text()
            .starts_with(verdict(e)),
        "{e:?}"
    );
    let out = h.frame(&a2, true, &open2, at2, &w, &mut rng);
    assert_eq!(sent(&out), listed(row.get("new_peer_ids_grants")));
    let (n, _) = h.set_of(&a2, &b).expect("the new peer_id's set");
    assert!(row.get("B_holds").text().contains(&hex(&n.0)));
}

/// R8.2 (§8: `ctype` values `0x3D` to `0x3F` are unused; K5P §8.1: an unknown `ctype` is
/// dropped and counted). Each of them with a `RELAY_OPEN`'s body, from A to the hub and from
/// the hub to A: none is a relay frame, so neither the hub nor a member is given one, and
/// the set A opened is unchanged. (The count is the data loop's, of frames it could not
/// read, `frames_malformed`, read by its own tests.)
#[test]
fn r8_2_the_unused_ctypes_are_no_relay_frame() {
    let row = spec_row("relay-audit-rows", "R8.2");
    let raw = by_hand_raw(&row);
    let (at, a, c0, body0) = raw[0].clone();
    let open = frame(c0, &body0);
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    h.frame(&a, true, &open, at, &w, &mut rng);
    let before = format!("{:?} {:?}", h.counters(), h.set_list());
    let listed: Vec<u8> = row
        .get("frames")
        .list()
        .iter()
        .map(|f| u8::from_str_radix(f.get("ctype").text().trim_start_matches("0x"), 16).unwrap())
        .collect();
    assert_eq!(listed, vec![0x3D, 0x3E, 0x3F]);
    for (_, _, ctype, body) in &raw[1..] {
        assert!(
            Frame::decode(*ctype, body).is_err(),
            "ctype {ctype:#04x} read as a relay frame"
        );
    }
    assert_eq!(format!("{:?} {:?}", h.counters(), h.set_list()), before);
}

/// R3.1 (§3: the relay's frames travel only on a normal session; a restricted,
/// control-only or join session carries none of them, either way). At A, each of the hub's
/// frames on a session that is not normal is dropped: nothing kept, nothing answered; the
/// grant on the normal session is taken. At the hub, A's open and close on such a session
/// are dropped and counted, and change no set. And each frame the wrong way: the hub takes
/// no grant, refusal or size, and a member answers no open.
#[test]
fn r3_1_the_relays_frames_go_only_on_a_normal_session() {
    let p = RustCrypto;
    let row = spec_row("relay-audit-rows", "R3.1");
    for x in row.get("at_A").list() {
        let f = frame(ctype_of(x.get("frame").text()), &x.get("body").bytes());
        let normal = x.get("session").text() == "normal";
        let mut m = Member::new();
        let (_, out) = m.frame(&p, &H, normal, &f, 1_000, &Lets(true));
        if normal {
            assert!(
                x.get("verdict").text().starts_with("taken"),
                "{}",
                x.get("verdict").text()
            );
        } else {
            assert!(out.is_empty(), "{}: answered", x.get("session").text());
            assert!(
                x.get("verdict")
                    .text()
                    .starts_with("dropped at relay 3/session")
            );
            assert_eq!(x.get("answered").text(), "nothing");
        }
    }
    let frames = by_hand(&row);
    let (at, b, open) = frames[0];
    let Frame::Open { peer: a, .. } = open else {
        panic!("B's open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    h.frame(&b, true, &open, at, &w, &mut rng);
    let sets = format!("{:?}", h.set_list());
    let mut dropped = h.counters().frames_dropped;
    let of_a = |name: &str| {
        frames
            .iter()
            .find(|(_, by, f)| *by == a && kind(f) == name)
            .map(|(at, _, f)| (*at, *f))
            .unwrap_or_else(|| panic!("A's {name} by hand"))
    };
    let by_hub = |name: &str| {
        frames
            .iter()
            .find(|(_, by, f)| *by == H && kind(f) == name)
            .map(|(at, _, f)| (*at, *f))
            .unwrap_or_else(|| panic!("the hub's {name} by hand"))
    };
    // A's open and close on a session that is not normal.
    for x in row.get("at_the_hub").list() {
        let (at, f) = of_a(x.get("frame").text());
        assert!(h.frame(&a, false, &f, at, &w, &mut rng).is_empty());
        dropped += 1;
        assert_eq!(
            h.counters().frames_dropped,
            dropped,
            "{}",
            x.get("verdict").text()
        );
    }
    // The wrong way: the hub takes no grant, refusal or size; a member answers no open.
    for x in row.get("the_wrong_way").list() {
        if let Some(name) = x.opt("at the hub, from A") {
            let (at, f) = if name.text() == "RELAY_GRANT" {
                (
                    at,
                    frame(0x39, &row.get("at_A").list()[0].get("body").bytes()),
                )
            } else {
                by_hub(name.text())
            };
            assert!(h.frame(&a, true, &f, at, &w, &mut rng).is_empty());
            dropped += 1;
            assert_eq!(
                h.counters().frames_dropped,
                dropped,
                "{}",
                x.get("verdict").text()
            );
        } else {
            let mut m = Member::new();
            let (c, out) = m.frame(&p, &H, true, &open, at, &Lets(true));
            assert_eq!(
                (c, out.len()),
                (Change::None, 0),
                "{}",
                x.get("verdict").text()
            );
        }
    }
    assert_eq!(format!("{:?}", h.set_list()), sets, "no set changed");
}

/// R3.19 (§3 step 1: the frame came on a normal session with A, and `admit(A)` is yes;
/// else it is dropped). A's open on its normal session with the hub while the working
/// state gives A `admit` control-only, then no: dropped each time, no answer, no set.
#[test]
fn r3_19_an_open_from_a_peer_not_admitted_is_dropped() {
    let row = spec_row("relay-audit-rows", "R3.19");
    let frames = by_hand(&row);
    let (at, a, open) = frames[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    for case in row.get("cases").list() {
        let mut w = World::of(&[a, b], 1472);
        w.admitted.remove(&a);
        let (mut h, mut rng) = fixed_hub(hub::Config::default());
        let out = h.frame(&a, true, &open, at, &w, &mut rng);
        assert_eq!(out.len() as u64, case.get("frames sent").number());
        assert_eq!(h.counters().made, case.get("sets made").number());
        assert!(
            case.get("verdict")
                .text()
                .starts_with("dropped at relay 3/1")
        );
        assert_eq!(h.counters().frames_dropped, 1);
    }
}

/// R3.20 (§3 step 2: an open naming the asker itself is refused with code 1). A's
/// `RELAY_OPEN` (req 7) naming A: `RELAY_REFUSE` code 1 to A, byte for byte; no set.
#[test]
fn r3_20_an_open_naming_the_asker_is_refused() {
    let row = spec_row("relay-audit-rows", "R3.20");
    let (at, a, open) = by_hand(&row)[0];
    let w = World::of(&[a], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let out = h.frame(&a, true, &open, at, &w, &mut rng);
    assert_eq!(sent(&out), listed(row.get("answer")));
    assert_eq!(h.sets(), 0);
}

/// R4.6 (§4 step 6: with no Validated or Suspect path to the receiver the hub drops and
/// counts; while that path is Suspect it forwards). An envelope from A under `42…` while
/// the hub's path to B is in Probing, while it has none, and while it is Suspect. The
/// path's state is the data loop's (its path manager answers `toward`, `None` for a
/// receiver with no Validated or Suspect path); the verdicts and the count on the set are
/// the hub's.
#[test]
fn r4_6_no_validated_or_suspect_path_to_the_receiver_drops() {
    let row = spec_row("relay-audit-rows", "R4.6");
    let (at, a, open) = by_hand(&row)[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    h.frame(&a, true, &open, at, &w, &mut rng);
    for (k, case) in row.get("cases").list().iter().enumerate() {
        let carries = case.get("case").text().contains("Suspect");
        let r = h.forward(
            &env_of(0x42, 74),
            1_000 + k as u64,
            &mut |q| *q == a,
            &mut |_| carries.then_some(1472),
        );
        let to: Vec<String> = case
            .get("sent to")
            .list()
            .iter()
            .map(|t| t.text().to_string())
            .collect();
        match r {
            Ok(f) => {
                assert_eq!(case.get("verdict").text(), "queued");
                assert_eq!(to, vec![hex(&f.to[..4])]);
            }
            Err(e) => {
                assert!(case.get("verdict").text().starts_with(verdict(e)), "{e:?}");
                assert!(to.is_empty());
            }
        }
    }
    let n = h.set_list()[0].counters.no_path;
    assert_eq!(
        n,
        row.get("counted_on_the_set")
            .get("step 6: no Validated or Suspect path to the receiver")
            .number()
    );
}

/// R6.1 (§6: each set's bucket, per direction: 100 Mbit/s, 2 MB deep). 1,430 envelopes of
/// 1,400 bytes from A under `42…` at 1 s and 1,430 from B under `43…`: in each direction
/// the first 1,428 pass (1,999,200 bytes) and the 1,429th is dropped, each direction on its
/// own; at 1.001 s A's bucket holds 800 + 12,500 bytes, so of 10 more 9 pass. Each drop is
/// counted on the set.
#[test]
fn r6_1_each_direction_has_its_own_bucket() {
    let row = spec_row("relay-audit-rows", "R6.1");
    let (at, a, open) = by_hand(&row)[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    h.frame(&a, true, &open, at, &w, &mut rng);
    let run = |h: &mut Hub, id: u8, from: PeerId, n: u64, now: u64| {
        let mut first_dropped = None;
        let mut passed = 0;
        for k in 1..=n {
            match h.forward(&env_of(id, 1_400), now, &mut |q| *q == from, &mut |_| {
                Some(1472)
            }) {
                Ok(_) => passed += 1,
                Err(e) => {
                    assert_eq!(verdict(e), "step 4");
                    first_dropped.get_or_insert(k);
                }
            }
        }
        (passed, first_dropped)
    };
    for (key, id, from, n, now) in [
        ("A_to_B_at_1", 0x42, a, 1_430, 1_000),
        ("B_to_A_at_1", 0x43, b, 1_430, 1_000),
        ("A_to_B_at_1_001", 0x42, a, 10, 1_001),
    ] {
        let (passed, first) = run(&mut h, id, from, n, now);
        let want = row.get(key);
        assert_eq!(passed, want.get("passed").number(), "{key}");
        assert_eq!(first, Some(want.get("first dropped").number()), "{key}");
    }
    assert_eq!(
        h.set_list()[0].counters.limit,
        row.get("counted_on_the_set")
            .get("step 4: over the set's limit")
            .number()
    );
}

/// A hub's randomness that draws the process bytes `44…` and then the ids of `ids`, in turn.
struct Script {
    process: bool,
    ids: Vec<u8>,
}

impl Random for Script {
    fn fill(&mut self, buf: &mut [u8]) {
        if !self.process {
            self.process = true;
            buf.fill(0x44);
            return;
        }
        buf.fill(self.ids.remove(0));
    }
}

/// R8.1 (§1: an envelope whose `sub` is not `0x00` is dropped at a peer). Envelopes from the
/// hub under `43…` (B's id toward A) with `sub` 01, 02, 80 and ff are refused by the
/// peer's reading of the envelope; with `sub` 00 it is taken, and A's set names it as from
/// B, lane 0.
#[test]
fn r8_1_a_peer_takes_only_sub_zero() {
    let p = RustCrypto;
    let row = spec_row("relay-audit-rows", "R8.1");
    let (at, a, open) = by_hand(&row)[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let out = h.frame(&a, true, &open, at, &w, &mut rng);
    let grant = out.iter().find(|(to, _)| *to == a).expect("a grant to A").1;
    let mut m = Member::new();
    m.frame(&p, &H, true, &grant, at, &Lets(true));
    for x in row.get("envelopes").list() {
        let e = x.get("envelope").bytes();
        assert_eq!(hex(&e[1..2]), x.get("sub").text());
        assert!(
            envelope::parse_at_peer(&e).is_err(),
            "sub {}",
            x.get("sub").text()
        );
        assert!(x.get("verdict").text().contains("sub is not 0x00"));
    }
    let mut e = row.get("envelopes").list()[0].get("envelope").bytes();
    e[1] = 0x00;
    let env = envelope::parse_at_peer(&e).expect("sub 00 taken");
    let (named, lane, _) = m.inbound(&H, &env.path_id).expect("an id A's set holds");
    assert_eq!((named, lane), (b, 0), "{}", row.get("sub_00").text());
}

/// R2.4 (§2: an id the hub draws again while it is live is drawn anew). A's set with B
/// lives (`42…` A to B, `43…` B to A); the hub's randomness then gives `42…`, `47…` and
/// `48…`; C's open to B makes a set with `47…` (C to B) and `48…` (B to C), granted to C
/// byte for byte; `42…` still names A to B, and an envelope from A under it and one from
/// C under `47…` both go to B.
#[test]
fn r2_4_an_id_drawn_again_while_live_is_drawn_anew() {
    let row = spec_row("relay-audit-rows", "R2.4");
    let frames = by_hand(&row);
    let (at0, a, open_a) = frames[0];
    let (at1, c, open_c) = frames[1];
    let Frame::Open { peer: b, .. } = open_a else {
        panic!("an open")
    };
    let w = World::of(&[a, b, c], 1472);
    let mut rng = Script {
        process: false,
        ids: vec![0x42, 0x43, 0x42, 0x47, 0x48],
    };
    let mut h = Hub::with_first_counter(hub::Config::default(), &mut rng, 0x4444_4444);
    h.frame(&a, true, &open_a, at0, &w, &mut rng);
    let out = h.frame(&c, true, &open_c, at1, &w, &mut rng);
    let to_c: Vec<_> = sent(&out)
        .into_iter()
        .filter(|(to, _)| *to == hex(&c[..4]))
        .collect();
    assert_eq!(to_c, listed(row.get("C_grant")));
    for (id, from, key) in [(0x42, a, "A_under_42"), (0x47, c, "C_under_47")] {
        let f = h
            .forward(&env_of(id, 74), 2_000, &mut |q| *q == from, &mut |_| {
                Some(1472)
            })
            .unwrap_or_else(|e| panic!("{key}: {e:?}"));
        assert_eq!(f.to, b, "{}", row.get(key).text());
    }
}

/// R3.24 (§3 step 5: an open for a set that exists repeats its grant to both, at most once
/// a second). A's opens naming B at 0, 0.5, 0.9, 1.5, 1.6 and 2.5 s: the set made at 0,
/// its grant again at 0.5, 1.5 and 2.5, nothing at 0.9 and 1.6; one set throughout.
#[test]
fn r3_24_a_repeated_open_repeats_the_grant_at_most_once_a_second() {
    let row = spec_row("relay-audit-rows", "R3.24");
    let frames = by_hand(&row);
    let a = frames[0].1;
    let Frame::Open { peer: b, .. } = frames[0].2 else {
        panic!("an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    for ((at, by, f), want) in frames.iter().zip(row.get("answers").list()) {
        let got: Vec<String> = h
            .frame(by, true, f, *at, &w, &mut rng)
            .iter()
            .map(|(to, f)| format!("{} to {}", kind(f), hex(&to[..4])))
            .collect();
        let want: Vec<String> = want
            .get("frames")
            .list()
            .iter()
            .map(|x| x.text().to_string())
            .collect();
        assert_eq!(got, want, "at {at} ms");
    }
    assert_eq!(h.sets(), 1);
    assert_eq!(h.counters().made, 1);
}

/// R3.26 (§3 step 7: an open over a configured limit is refused with code 4). With one set
/// made already (by A with C, by B with C, or C and B's set with the hub's total at 1),
/// A's open naming B (req 7) is refused, code 4, each time; no set for A and B.
#[test]
fn r3_26_an_open_over_a_limit_is_refused_with_code_4() {
    let row = spec_row("relay-audit-rows", "R3.26");
    let frames = by_hand(&row);
    let a = frames[1].1;
    let Frame::Open { peer: b, .. } = frames[1].2 else {
        panic!("A's open naming B")
    };
    let first: Vec<_> = row
        .get("cases")
        .list()
        .iter()
        .map(|c| c.get("case").text().to_string())
        .collect();
    assert_eq!(first.len(), 3);
    for (k, case) in row.get("cases").list().iter().enumerate() {
        // The set already made: A's with C, then B's with C (C's open), then C and B's.
        let (made_by, made) = match k {
            0 => (frames[0].1, frames[0].2),
            _ => (frames[2].1, frames[2].2),
        };
        let cfg = match k {
            2 => hub::Config {
                total: 1,
                ..hub::Config::default()
            },
            _ => hub::Config {
                per_peer: 1,
                ..hub::Config::default()
            },
        };
        let w = World::of(&[a, b, C], 1472);
        let (mut h, mut rng) = fixed_hub(cfg);
        assert_eq!(
            h.frame(&made_by, true, &made, 0, &w, &mut rng).len(),
            2,
            "{first:?}"
        );
        let out = h.frame(&a, true, &frames[1].2, frames[1].0, &w, &mut rng);
        assert_eq!(sent(&out), vec![(hex(&a[..4]), "0700000004".to_string())]);
        assert!(h.set_of(&a, &b).is_none());
        assert!(case.get("A's open naming B").text().contains("code 4"));
    }
}

/// R3.30 (relay drafts 12 and 14: a grant to a peer whose relayed lease is out is closed,
/// nothing kept; when the lease is back the peer's own open is granted and kept). A starts
/// with no relayed lease; at 1 s B opens to A (req 9) and the hub grants to both: A answers
/// with `RELAY_CLOSE`, keeps nothing, and the hub, given that close, deletes the set and
/// tells B. At 5 s A's lease is armed and A opens (req 7): granted, and the set kept. Every
/// frame byte for byte.
#[test]
fn r3_30_a_grant_while_the_lease_is_out_is_closed_and_the_own_open_is_kept() {
    let p = RustCrypto;
    let row = spec_row("relay-audit-rows", "R3.30");
    let (at, b, open_b) = by_hand(&row)[0];
    let Frame::Open { peer: a, .. } = open_b else {
        panic!("B's open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let out = h.frame(&b, true, &open_b, at, &w, &mut rng);
    let (_, g1) = out.iter().find(|(to, _)| *to == a).expect("the grant to A");
    assert_eq!(hex(&g1.encode()), row.get("grant_at_1").text());
    let mut m = Member::new();
    let (_, answers) = m.frame(&p, &H, true, g1, at, &LeaseOut(true));
    assert_eq!(sent(&answers), listed(row.get("A_answers")));
    assert!(m.held(&H, &b).is_none(), "nothing kept");
    let (_, close) = &answers[0];
    let then = h.frame(&a, true, close, at, &w, &mut rng);
    assert_eq!(sent(&then), listed(row.get("the_hub_then")));
    // At 5 s the lease is armed and A needs the path.
    let mut opens = recheck(&mut m, &LeaseOut(false), 5_000);
    if opens.is_empty() {
        opens = m.want(&H, &b, 1, 5_000);
    }
    assert_eq!(opens.len(), 1, "{opens:?}");
    // `req` is the asker's own choice (§3); the record's A chose 7. The rest of the body is
    // the rule's, and is compared; the hub is given the record's open.
    let want = unhex(row.get("A_open_at_5").text());
    assert_eq!(hex(&opens[0].1.encode()[4..]), hex(&want[4..]));
    let open5 = frame(0x38, &want);
    let out = h.frame(&a, true, &open5, 5_000, &w, &mut rng);
    let (_, g5) = out
        .iter()
        .find(|(to, _)| *to == a)
        .expect("the grant to A at 5");
    assert_eq!(hex(&g5.encode()), row.get("grant_at_5").text());
    let (_, kept) = m.frame(&p, &H, true, g5, 5_000, &LeaseOut(false));
    assert!(kept.is_empty(), "the grant kept: {kept:?}");
    let held = m.held(&H, &b).expect("A holds the set");
    assert!(row.get("A_holds").text().contains(&hex(&held.set_no.0)));
}

/// A member's view in which the peers of `no` are no longer admitted on a relayed path,
/// or no longer let talk; every other peer is.
struct Refused(Vec<PeerId>);
impl MemberView for Refused {
    fn relayed_ok(&self, p: &PeerId) -> bool {
        !self.0.contains(p)
    }
    fn admitted(&self, _: &PeerId) -> bool {
        true
    }
    fn relayed_lease(&self, _: &PeerId) -> bool {
        true
    }
    fn lease_out_only(&self, _: &PeerId) -> bool {
        false
    }
}

/// R7.8 (§7: a member's own state ends its sets: a peer it no longer admits on a relayed
/// path, or that its policy no longer lets it talk to, or its relayed lease running out;
/// the set is erased in that step and `RELAY_CLOSE` sent to the hub). A holds its set with
/// B (opened at 0) and one with C (opened at 1, req 8). At 2 nothing changes; at 3 its own
/// state stops admitting B: B's set erased and closed, and the hub, given that close,
/// deletes it and tells B; at 4 its policy stops A and C talking: C's set erased and
/// closed; then an envelope from the hub under `43…`, B's old id toward A, finds nothing at
/// A. In a second run A's relayed lease runs out at 5 while it holds its set with B: the
/// same close. Every frame byte for byte.
#[test]
fn r7_8_a_members_own_state_ends_its_sets() {
    let p = RustCrypto;
    let row = spec_row("relay-audit-rows", "R7.8");
    let frames = by_hand(&row);
    let a = frames[0].1;
    let Frame::Open { peer: b, .. } = frames[0].2 else {
        panic!("A's open naming B")
    };
    let Frame::Open { peer: c, .. } = frames[1].2 else {
        panic!("A's open naming C")
    };
    let w = World::of(&[a, b, c], 1472);
    let start = |w: &World| {
        let (mut h, mut rng) = fixed_hub(hub::Config::default());
        let mut m = Member::new();
        for (at, by, f) in &frames {
            for (to, g) in h.frame(by, true, f, *at, w, &mut rng) {
                if to == a {
                    m.frame(&p, &H, true, &g, *at, &Lets(true));
                }
            }
        }
        (h, rng, m)
    };
    let (mut h, mut rng, mut m) = start(&w);
    assert!(m.held(&H, &b).is_some() && m.held(&H, &c).is_some());
    assert_eq!(
        sent(&recheck(&mut m, &Refused(vec![]), 2_000)),
        listed(row.get("erased_at_2"))
    );
    let at3 = recheck(&mut m, &Refused(vec![b]), 3_000);
    assert_eq!(sent(&at3), listed(row.get("closes_at_3")));
    assert!(m.held(&H, &b).is_none(), "B's set erased");
    let then = h.frame(&a, true, &at3[0].1, 3_000, &w, &mut rng);
    assert_eq!(sent(&then), listed(row.get("the_hub_on_that_close")));
    let at4 = recheck(&mut m, &Refused(vec![b, c]), 4_000);
    assert_eq!(sent(&at4), listed(row.get("closes_at_4")));
    assert!(m.held(&H, &c).is_none(), "C's set erased");
    assert!(m.inbound(&H, &PathId([0x43; 8])).is_none());
    assert!(
        row.get("envelope_under_the_old_id")
            .text()
            .starts_with("dropped at relay 4/2")
    );
    // The second run: the lease runs out at 5 s.
    let (_, _, mut m) = start(&w);
    let out = recheck(&mut m, &LeaseOut(true), 5_000);
    let to_b: Vec<_> = sent(&out)
        .into_iter()
        .filter(|(_, body)| body.starts_with(&hex(&b)))
        .collect();
    assert_eq!(to_b, listed(row.get("lease_runs_out")));
    assert!(m.held(&H, &b).is_none());
}

/// R3.18 (§3: an open refused with code 3, no session for the other peer, or code 4, over a
/// limit, makes the asker wait 10 s, doubling up to 600 s; a grant ends the waits). A needs
/// its relayed path to B every second from 0, on a hub fed §9's randomness. With code 3 (B
/// has no session with the hub until 1,300 s) A opens at 0, 10, 30, 70, 150, 310, 630 and
/// 1,230 s, each refused, and at 1,830 s is granted. With code 4 (a per-peer limit of 0)
/// A opens at 0, 10, 30 and 70 s, each refused.
#[test]
fn r3_18_refusals_make_the_asker_wait_and_double() {
    let p = RustCrypto;
    let row = spec_row("relay-audit-rows", "R3.18");
    let (a, b) = ids();
    for (case, until_s, cfg) in [
        ("code_3", 1_900u64, hub::Config::default()),
        (
            "code_4",
            100,
            hub::Config {
                per_peer: 0,
                ..hub::Config::default()
            },
        ),
    ] {
        let mut w = World::of(&[a, b], 1472);
        if case == "code_3" {
            w.lanes.remove(&b);
        }
        let (mut h, mut rng) = fixed_hub(cfg);
        let mut m = Member::new();
        let (mut opens, mut answers) = (Vec::new(), Vec::new());
        for s in 0..=until_s {
            let now = s * 1_000;
            if case == "code_3" && s == 1_300 {
                w.lanes.insert(b, 4);
            }
            let mut out = m.want(&H, &b, 1, now);
            out.extend(m.tick(now, &Lets(true), &|_, _| None, &|_| true));
            for (_, f) in out {
                if !matches!(f, Frame::Open { .. }) {
                    continue;
                }
                opens.push(s);
                for (to, g) in h.frame(&a, true, &f, now, &w, &mut rng) {
                    if to == a {
                        answers.push(format!("t={s} {}", kind(&g)));
                        m.frame(&p, &H, true, &g, now, &Lets(true));
                    }
                }
            }
        }
        let want = row.get(case);
        let at: Vec<u64> = want
            .get("opens at")
            .list()
            .iter()
            .map(|x| x.number())
            .collect();
        assert_eq!(opens, at, "{case}: when A opened");
        let said: Vec<String> = want
            .get("answers")
            .list()
            .iter()
            .map(|x| x.text().to_string())
            .collect();
        assert_eq!(answers, said, "{case}: the hub's answers");
    }
}

/// R5.6 (§5: the names' shorter prefixes, K5P's "/48" and "/32", are prefixes of the
/// pair's hash and name no wider group; two pairs share them only by chance). The names of
/// A's pair (`a1…` at hub `41…`, path `42…`) and C's (`4c…`, path `70…`), byte for byte, and
/// their "/32" and "/48" differ; then the first two `peer_id`s `71 ‖ k` (k little-endian
/// over 15 bytes, from 0) whose pair hashes at hub `41…` agree in their first 3 bytes: the
/// record's two, found at its count of tries, sharing a "/32" and not a "/48". (How K5P's
/// source budget spends those levels under the flood is k5-p's, read by its own tests;
/// the second colliding name's path is not stated, so its pair, its first 8 bytes, is
/// compared.)
#[test]
fn r5_6_the_names_prefixes_name_no_wider_group() {
    let p = RustCrypto;
    let row = spec_row("relay-audit-rows", "R5.6");
    let names = row.get("names");
    let a: PeerId = [0xA1; 16];
    let c: PeerId = [0x4C; 16];
    let na = name::name(&p, &H, &a, &PathId([0x42; 8]));
    let nc = name::name(&p, &H, &c, &PathId([0x70; 8]));
    assert_eq!(hex(&na), names.get("A's pair").text());
    assert_eq!(hex(&nc), names.get("C's pair").text());
    assert_ne!(na[..4], nc[..4], "their /32s differ");
    assert_ne!(na[..6], nc[..6], "their /48s differ");
    let col = row.get("colliding_pairs");
    let mut seen: HashMap<[u8; 3], u64> = HashMap::new();
    let mut found = None;
    for k in 0..100_000u64 {
        let mut id = [0u8; 16];
        id[0] = 0x71;
        id[1..9].copy_from_slice(&k.to_le_bytes());
        let n = name::name(&p, &H, &id, &PathId([0x42; 8]));
        let three: [u8; 3] = n[1..4].try_into().unwrap();
        if let Some(&first) = seen.get(&three) {
            found = Some((first, k));
            break;
        }
        seen.insert(three, k);
    }
    let (first, second) = found.expect("a collision");
    assert_eq!(second + 1, col.get("tries before the collision").number());
    let id_of = |k: u64| {
        let mut id = [0u8; 16];
        id[0] = 0x71;
        id[1..9].copy_from_slice(&k.to_le_bytes());
        hex(&id)
    };
    let ids: Vec<String> = col
        .get("peer_ids")
        .list()
        .iter()
        .map(|x| x.text().to_string())
        .collect();
    assert_eq!(vec![id_of(first), id_of(second)], ids);
    let n0 = name::name(
        &p,
        &H,
        &unhex(&ids[0]).try_into().unwrap(),
        &PathId([0x42; 8]),
    );
    let n1 = name::name(
        &p,
        &H,
        &unhex(&ids[1]).try_into().unwrap(),
        &PathId([0x42; 8]),
    );
    let listed: Vec<String> = col
        .get("names")
        .list()
        .iter()
        .map(|x| x.text().to_string())
        .collect();
    assert_eq!(hex(&n0), listed[0]);
    assert_eq!(hex(&n1[..8]), listed[1][..16], "the second pair");
    assert_eq!(n0[..4], n1[..4], "a shared /32");
    assert_ne!(n0[..6], n1[..6], "not a shared /48");
}

/// R3.13 (§3's third case: a relayed path that worked and has gone to Probing, while the
/// machine's own path to the hub is Validated, opens at once, and again no sooner than 10
/// seconds after). A's relayed path to B, Validated since its grant at 0, goes to Probing
/// at 5 s, is Validated again at 7 and goes to Probing again at 8 (lost to 20): A opens at
/// 5, not at 8 (within 10 s of the last), and next at 15. The frames byte for byte as the
/// record's account gives them. (Which state the path is in is the path manager's; it is
/// given here as the record states it.)
#[test]
fn r3_13_a_relayed_path_that_stopped_opens_at_once_and_then_after_10_seconds() {
    let p = RustCrypto;
    let row = spec_row("relay-audit-rows", "R3.13");
    let (at, a, open) = by_hand(&row)[0];
    let Frame::Open { peer: b, .. } = open else {
        panic!("an open")
    };
    let w = World::of(&[a, b], 1472);
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let mut m = Member::new();
    let mut account = Vec::new();
    let mut deliver =
        |h: &mut Hub, m: &mut Member, f: &Frame, s: u64, account: &mut Vec<String>| {
            account.push(format!("{s} hub {}", hex(&f.encode())));
            for (to, g) in h.frame(&a, true, f, s * 1_000, &w, &mut rng) {
                let who = if to == a { "A" } else { "B" };
                account.push(format!("{s} {who} {}", hex(&g.encode())));
                if to == a {
                    m.frame(&p, &H, true, &g, s * 1_000, &Lets(true));
                }
            }
        };
    deliver(&mut h, &mut m, &open, at / 1_000, &mut account);
    let mut opens = Vec::new();
    for s in 1..=20u64 {
        let since = match s {
            5..=6 => Some(5_000),
            8..=20 => Some(8_000),
            _ => None,
        };
        let out = m.tick(
            s * 1_000,
            &Lets(true),
            &|_, _| {
                since.map(|t| Stuck {
                    since: Some(t),
                    worked: true,
                })
            },
            &|_| true,
        );
        for (_, f) in out {
            if matches!(f, Frame::Open { .. }) {
                opens.push(s);
                deliver(&mut h, &mut m, &f, s, &mut account);
            }
        }
    }
    let want: Vec<u64> = row.get("opens").list().iter().map(|x| x.number()).collect();
    assert_eq!(opens, want);
    let listed: Vec<String> = row
        .get("account")
        .get("frames")
        .list()
        .iter()
        .map(|f| {
            format!(
                "{} {} {}",
                f.get("t").number(),
                f.get("to").text(),
                f.get("body").text()
            )
        })
        .collect();
    // `req` is the asker's own choice (§3): the record's A chose 7, this member counts from
    // 1. It is the first 4 bytes of A's opens and of the grants to A, and is not compared.
    let unreq = |v: &[String]| -> Vec<String> {
        v.iter()
            .map(|e| {
                let mut w = e.splitn(3, ' ');
                let (t, who, body) = (w.next().unwrap(), w.next().unwrap(), w.next().unwrap());
                if who == "B" {
                    e.clone()
                } else {
                    format!("{t} {who} ........{}", &body[8..])
                }
            })
            .collect()
    };
    assert_eq!(unreq(&account), unreq(&listed));
}

/// EN44 (relay draft 27, §3's second case and "The same `set_no`"), the reference's
/// record `relay-draft-27`, the relay layer's half on a real hub and two real members:
/// a gap that ends on the old session. A and B hold a set through H, opened by A at 0 s.
/// At 25.027 s A's old session with H counts again, A having held none that counted
/// (the record's input: a response authenticated on it after `DEAD_AFTER`): **A sends
/// `RELAY_OPEN` for the pair;** H holds the set and sends its grant again, to A and to
/// B, with the same `set_no`; each member keeps the set and says the grant repeated. At
/// 26.004 s A's new session with H is Established while one counts: **no second open.**
///
/// **Compared with the record:** the set A holds from 0 s; who opens after 0 s and how
/// often; the grants that answer, by receiver and `set_no`; each member's log, written
/// in the record's words. **Taken from the record as given:** the instants (a member
/// here is told the time), and that both relayed paths are in Probing when the grant
/// repeats, which words the grant's line. What the paths then do (the schedule started
/// again at 25.029 s, Validated at 25.033 s) is k5-net-path's replay of this record.
#[test]
fn en44_replayed_a_gap_that_ends_on_the_old_session() {
    let file = vector("relay-draft-27");
    let r = file
        .get("rows")
        .list()
        .iter()
        .find(|row| row.get("id").text() == "EN44")
        .expect("EN44");
    let seen = r.get("observed");
    let (a, b) = ids();
    let (mut h, mut rng) = fixed_hub(hub::Config::default());
    let w = World::of(&[a, b], 1472);
    let p = RustCrypto;
    let (mut ma, mut mb) = (Member::new(), Member::new());
    let (mut a_log, mut b_log): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    // Gives each of the hub's frames to the member it is for, and says what changed.
    let deliver = |back: Vec<(PeerId, Frame)>,
                   ms: u64,
                   ma: &mut Member,
                   mb: &mut Member|
     -> Vec<(PeerId, Frame, Change)> {
        back.into_iter()
            .map(|(to, f)| {
                let m = if to == a { &mut *ma } else { &mut *mb };
                let (c, ans) = m.frame(&p, &H, true, &f, ms, &Lets(true));
                assert!(ans.is_empty(), "a member answers no grant it keeps");
                (to, f, c)
            })
            .collect()
    };
    // 0 s: A opens with one lane; H makes the set; both store it.
    let opens = ma.want(&H, &b, 1, 0);
    assert_eq!(opens.len(), 1, "A's open at 0 s");
    let back = h.frame(&a, true, &opens[0].1, 0, &w, &mut rng);
    for (to, _, c) in deliver(back, 0, &mut ma, &mut mb) {
        let Change::Stored { set, .. } = c else {
            panic!("a grant stored at 0 s: {c:?}");
        };
        let log = if to == a { &mut a_log } else { &mut b_log };
        log.push(stored_line(0, &set));
    }
    let set = ma.held(&H, &b).expect("A holds the set");
    assert_eq!(
        hex(&set.set_no.0),
        seen.get("the set A held at 0 s").text(),
        "EN44: the set"
    );
    // The record's one open after 0 s: by A, on its old session, at 25.027 s.
    let opens_rec = seen.get("RELAY_OPENs (t, by, on which session)").list();
    assert_eq!(
        opens_rec.len(),
        1,
        "EN44: the record has one open after 0 s"
    );
    let row = opens_rec[0].list();
    let (t_open, by, on) = (row[0].text(), row[1].text(), row[2].text());
    assert_eq!((t_open, by, on), ("25.027", "A", "old"));
    // A's old session with H counts again, A having held none that counted.
    let opens = ma.hub_session(&H, false, 25_027, &Lets(true));
    assert_eq!(opens.len(), 1, "EN44: A opens for its one pair");
    a_log.push(format!(
        "t={t_open} a session with hub {} counts again after a gap (a packet authenticated \
         on it after DEAD_AFTER, relay draft 27): RELAY_OPEN for {} pair(s)",
        short(&H),
        opens.len()
    ));
    // B's session with H never stopped counting: nothing from B.
    assert!(mb.hub_session(&H, true, 25_027, &Lets(true)).is_empty());
    let back = h.frame(&a, true, &opens[0].1, 25_028, &w, &mut rng);
    // The grants: to A and to B, the same set_no, 2 ms after the open (1 ms a hop).
    let grants_rec: Vec<(String, String, String)> = seen
        .get("grants (t, to, set_no)")
        .list()
        .iter()
        .map(|g| {
            let g = g.list();
            (
                g[0].text().to_string(),
                g[1].text().to_string(),
                g[2].text().to_string(),
            )
        })
        .collect();
    let mut grants: Vec<(String, String, String)> = Vec::new();
    for (to, f, c) in deliver(back, 25_029, &mut ma, &mut mb) {
        let Frame::Grant { set_no, .. } = f else {
            panic!("the hub answers the open with grants: {f:?}");
        };
        let who = if to == a { "A" } else { "B" };
        let other = if to == a { b } else { a };
        assert_eq!(
            c,
            Change::Repeated {
                hub: H,
                peer: other
            },
            "EN44: the grant to {who} repeats the set it holds"
        );
        grants.push(("25.029".into(), who.into(), hex(&set_no.0)));
        // The record's input: both relayed paths have been in Probing since the cut.
        let log = if to == a { &mut a_log } else { &mut b_log };
        log.push(repeated_line("25.029", &set_no, set.lanes, true));
    }
    grants.sort();
    assert_eq!(grants, grants_rec, "EN44: the grants that answer the open");
    assert_eq!(ma.held(&H, &b), Some(set), "EN44: A keeps the set");
    // A's handshake completes at 26.004 s: the new session is not after a gap.
    assert!(
        ma.hub_session(&H, true, 26_004, &Lets(true)).is_empty(),
        "EN44: no second RELAY_OPEN"
    );
    a_log.push(format!(
        "t=26.004 a session with hub {} Established (a rekey): no RELAY_OPEN",
        short(&H)
    ));
    assert_eq!(a_log, texts(seen.get("A's log")), "EN44: A's log");
    assert_eq!(b_log, texts(seen.get("B's log")), "EN44: B's log");
    assert_eq!(h.sets(), 1, "EN44: the hub holds the one set throughout");
}
