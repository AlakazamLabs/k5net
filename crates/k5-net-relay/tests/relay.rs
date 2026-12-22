//! The relay's rows that its own state decides (`spec/k5p-relay-v1.md` §9): a hub and two
//! or three members, driven frame by frame. The rows that need sessions, paths and
//! sockets are the daemon's tests; the byte vectors are the reference's, read in
//! `tests/vectors.rs`.

use std::collections::{HashMap, HashSet};

use k5net_relay::envelope::{self, PathId};
use k5net_relay::frames::{Code, Frame, PeerId, SetNo};
use k5net_relay::hub::{self, Drop, Hub, HubView, Random};
use k5net_relay::member::{Change, Member, MemberView, Stuck};
use k5p_crypto::RustCrypto;

const H: PeerId = [0x41; 16];
const A: PeerId = [0xA0; 16];
const B: PeerId = [0xB0; 16];
const C: PeerId = [0xC0; 16];

/// A counter's bytes: every id differs, and a test can see which came first.
struct Seq(u64);
impl Random for Seq {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.chunks_mut(8) {
            self.0 += 1;
            let x = self.0.to_le_bytes();
            b.copy_from_slice(&x[..b.len()]);
        }
    }
}

/// A random source that repeats its first id once, then counts.
struct Repeat(u64, bool);
impl Random for Repeat {
    fn fill(&mut self, buf: &mut [u8]) {
        if buf.len() == 8 && !self.1 && self.0 >= 2 {
            self.1 = true;
            buf.copy_from_slice(&1u64.to_le_bytes());
            return;
        }
        self.0 += 1;
        let x = self.0.to_le_bytes();
        let n = buf.len().min(8);
        buf[..n].copy_from_slice(&x[..n]);
    }
}

#[derive(Default)]
struct World {
    admitted: HashSet<PeerId>,
    no_talk: HashSet<(PeerId, PeerId)>,
    lanes: HashMap<PeerId, u8>,
    any: HashSet<PeerId>,
    size: HashMap<PeerId, u16>,
}

impl World {
    fn three() -> World {
        let mut w = World::default();
        for p in [A, B, C] {
            w.admitted.insert(p);
            w.lanes.insert(p, 4);
            w.any.insert(p);
            w.size.insert(p, 1472);
        }
        w
    }
}

impl HubView for World {
    fn admitted_member(&self, p: &PeerId) -> bool {
        self.admitted.contains(p)
    }
    fn may_talk(&self, a: &PeerId, b: &PeerId) -> bool {
        !self.no_talk.contains(&(*a, *b)) && !self.no_talk.contains(&(*b, *a))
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

fn open(req: u32, peer: PeerId, lanes: u8) -> Frame {
    Frame::Open { req, peer, lanes }
}

fn grant_to(out: &[(PeerId, Frame)], to: PeerId) -> Frame {
    out.iter()
        .find(|(p, f)| *p == to && matches!(f, Frame::Grant { .. }))
        .unwrap_or_else(|| panic!("no grant to {:02x}: {out:?}", to[0]))
        .1
}

fn ids_of(f: &Frame) -> (SetNo, Vec<(PathId, PathId)>) {
    let Frame::Grant {
        set_no, ids, lanes, ..
    } = f
    else {
        panic!("not a grant: {f:?}")
    };
    (
        *set_no,
        ids[..usize::from(*lanes)]
            .iter()
            .map(|l| (l.send_id, l.recv_id))
            .collect(),
    )
}

fn hub_with_set(w: &World, lanes: u8) -> (Hub, Frame, Frame) {
    let mut rng = Seq(0);
    let mut h = Hub::new(hub::Config::default(), &mut rng);
    let out = h.frame(&A, true, &open(7, B, lanes), 0, w, &mut rng);
    assert_eq!(out.len(), 2, "{out:?}");
    (h, grant_to(&out, A), grant_to(&out, B))
}

/// EV3's frames, EV5 (a second open from the other peer: the same ids and `set_no`, to
/// both), and the pairing of ids: A's `send_id` is B's `recv_id`.
#[test]
fn a_grant_goes_to_both_and_a_second_open_gives_the_same_set() {
    let w = World::three();
    let (mut h, ga, gb) = hub_with_set(&w, 2);
    let Frame::Grant {
        req, peer, size, ..
    } = ga
    else {
        unreachable!()
    };
    assert_eq!(
        (req, peer, size),
        (7, B, 1440),
        "the asker's req; the hub's figure"
    );
    let Frame::Grant { req, peer, .. } = gb else {
        unreachable!()
    };
    assert_eq!((req, peer), (0, A));
    let (na, ia) = ids_of(&ga);
    let (nb, ib) = ids_of(&gb);
    assert_eq!(na, nb);
    assert_eq!(ia.len(), 2);
    for l in 0..2 {
        assert_eq!(ia[l].0, ib[l].1, "A's send_id is B's recv_id");
        assert_eq!(ia[l].1, ib[l].0);
    }
    let mut rng = Seq(1000);
    let again = h.frame(&B, true, &open(9, A, 2), 1_000, &w, &mut rng);
    assert_eq!(ids_of(&grant_to(&again, A)), (na, ia));
    assert_eq!(ids_of(&grant_to(&again, B)), (nb, ib));
    assert_eq!(h.sets(), 1);
    // At most one repeat per set per second.
    assert!(
        h.frame(&B, true, &open(10, A, 2), 1_500, &w, &mut rng)
            .is_empty()
    );
    assert_eq!(
        h.frame(&A, true, &open(11, B, 2), 2_000, &w, &mut rng)
            .len(),
        2
    );
}

/// EN7: codes 1 to 4; EN8: an open on a session of another kind is dropped.
#[test]
fn opens_are_refused_with_their_codes_and_dropped_off_normal_sessions() {
    let mut w = World::three();
    let mut rng = Seq(0);
    let mut h = Hub::new(
        hub::Config {
            per_peer: 1,
            ..hub::Config::default()
        },
        &mut rng,
    );
    let code = |out: Vec<(PeerId, Frame)>| match out.as_slice() {
        [(to, Frame::Refuse { req: 5, code })] if *to == A => *code,
        _ => panic!("{out:?}"),
    };
    let removed = [0xD0; 16];
    assert_eq!(
        code(h.frame(&A, true, &open(5, removed, 1), 0, &w, &mut rng)),
        Code::NotAdmitted
    );
    assert_eq!(
        code(h.frame(&A, true, &open(5, A, 1), 0, &w, &mut rng)),
        Code::NotAdmitted
    );
    w.no_talk.insert((A, C));
    assert_eq!(
        code(h.frame(&A, true, &open(5, C, 1), 0, &w, &mut rng)),
        Code::MayNotTalk
    );
    w.lanes.remove(&C);
    w.no_talk.clear();
    assert_eq!(
        code(h.frame(&A, true, &open(5, C, 1), 0, &w, &mut rng)),
        Code::NoSession
    );
    w.lanes.insert(C, 4);
    assert_eq!(h.frame(&A, true, &open(5, B, 1), 0, &w, &mut rng).len(), 2);
    assert_eq!(
        code(h.frame(&A, true, &open(5, C, 1), 0, &w, &mut rng)),
        Code::Limit,
        "one set a peer"
    );
    assert_eq!(h.counters().refused, [2, 1, 1, 1]);
    // EN8: not a normal session (restricted, control-only, join): dropped, nothing sent.
    assert!(
        h.frame(&C, false, &open(5, B, 1), 0, &w, &mut rng)
            .is_empty()
    );
    // From a peer the hub doesn't admit: dropped.
    w.admitted.remove(&C);
    assert!(
        h.frame(&C, true, &open(5, B, 1), 0, &w, &mut rng)
            .is_empty()
    );
    assert_eq!(h.counters().frames_dropped, 2);
}

/// The forwarding rule: EN1 (unknown id, short, `sub` 1), EN2/EN3 (the source check, and
/// no lockout), EN11 (1322 forwarded toward a 1232 leg, with "don't fragment" clear; 1323
/// dropped), EN21 (Suspect counts, as the caller's source check says), EN20 (lane 3 under
/// lane 0's id is forwarded: the check is "any lane of A").
#[test]
fn forwarding_checks_the_id_the_source_the_size_and_the_path() {
    let w = World::three();
    let (mut h, ga, _) = hub_with_set(&w, 1);
    let (_, ia) = ids_of(&ga);
    let a_to_b = ia[0].0;
    let inner = vec![0x06u8; 64];
    let dg = envelope::wrap(a_to_b, &inner);
    let mut ok = |p: &PeerId| *p == A;
    let mut leg = |p: &PeerId| (*p == B).then_some(1232u16);
    let f = h.forward(&dg, 1, &mut ok, &mut leg).unwrap();
    assert_eq!((f.to, f.lane, f.fragment), (B, 0, false));
    assert!(h.alive(&f.ticket));
    // EN1.
    assert_eq!(
        h.forward(
            &envelope::wrap(PathId([0xEE; 8]), &inner),
            1,
            &mut ok,
            &mut leg
        ),
        Err(Drop::UnknownId)
    );
    assert_eq!(
        h.forward(&dg[..25], 1, &mut ok, &mut leg),
        Err(Drop::Malformed)
    );
    let mut sub1 = dg.clone();
    sub1[1] = 1;
    assert_eq!(h.forward(&sub1, 1, &mut ok, &mut leg), Err(Drop::Malformed));
    // EN2, EN3: ten thousand from elsewhere, then the real one.
    let mut not_a = |_: &PeerId| false;
    for _ in 0..10_000 {
        assert_eq!(h.forward(&dg, 2, &mut not_a, &mut leg), Err(Drop::Source));
    }
    assert!(h.forward(&dg, 2, &mut ok, &mut leg).is_ok(), "no lockout");
    // EN11.
    let at = envelope::wrap(a_to_b, &vec![0x06; 1312]);
    assert_eq!(at.len(), 1322);
    assert!(h.forward(&at, 3, &mut ok, &mut leg).unwrap().fragment);
    let over = envelope::wrap(a_to_b, &vec![0x06; 1313]);
    assert_eq!(h.forward(&over, 3, &mut ok, &mut leg), Err(Drop::TooLong));
    // No path to B.
    let mut none = |_: &PeerId| None;
    assert_eq!(h.forward(&dg, 3, &mut ok, &mut none), Err(Drop::NoPath));
    let c = h.set_counters(&A, &B).unwrap();
    assert_eq!(
        (c.source, c.too_long, c.no_path, c.forwarded),
        (10_000, 1, 1, 3)
    );
    assert_eq!(h.counters().unknown_id, 1);
    assert_eq!(h.counters().malformed, 2);
}

/// §6: one direction's bucket runs dry; the other direction is untouched; nothing is
/// sent back.
#[test]
fn a_set_over_its_bucket_drops() {
    let w = World::three();
    let mut rng = Seq(0);
    let mut h = Hub::new(
        hub::Config {
            rate: 1_000,
            depth: 3_000,
            ..hub::Config::default()
        },
        &mut rng,
    );
    let out = h.frame(&A, true, &open(1, B, 1), 0, &w, &mut rng);
    let (_, ia) = ids_of(&grant_to(&out, A));
    let ab = envelope::wrap(ia[0].0, &[6u8; 990]);
    let ba = envelope::wrap(ia[0].1, &[6u8; 990]);
    let mut ok = |_: &PeerId| true;
    let mut leg = |_: &PeerId| Some(1472u16);
    for _ in 0..3 {
        assert!(h.forward(&ab, 0, &mut ok, &mut leg).is_ok());
    }
    assert_eq!(h.forward(&ab, 0, &mut ok, &mut leg), Err(Drop::Limit));
    assert!(
        h.forward(&ba, 0, &mut ok, &mut leg).is_ok(),
        "per direction"
    );
    assert!(h.forward(&ab, 1_000, &mut ok, &mut leg).is_ok(), "refilled");
}

/// EN4, EN5, EN6: a removal, a suspension, a freeze's carried removal, a policy change.
/// The set dies at the step that changes the working state: the next envelope finds no
/// id, one already taken (in a lane's queue) fails at the flush (§4 step 7); `RELAY_CLOSE`
/// to the other peer, or to both for `may_talk`.
#[test]
fn a_change_of_the_working_state_kills_the_set_at_once() {
    for why in ["removed", "suspended", "carried", "policy"] {
        let mut w = World::three();
        let (mut h, ga, _) = hub_with_set(&w, 1);
        let (set_no, ia) = ids_of(&ga);
        let dg = envelope::wrap(ia[0].0, &[6u8; 64]);
        let mut ok = |_: &PeerId| true;
        let mut leg = |_: &PeerId| Some(1472u16);
        let queued = h.forward(&dg, 1, &mut ok, &mut leg).unwrap();
        if why == "policy" {
            w.no_talk.insert((A, B));
        } else {
            w.admitted.remove(&A);
        }
        let out = h.recheck(&w);
        let want: Vec<(PeerId, Frame)> = if why == "policy" {
            vec![
                (A, Frame::Close { peer: B, set_no }),
                (B, Frame::Close { peer: A, set_no }),
            ]
        } else {
            vec![(B, Frame::Close { peer: A, set_no })]
        };
        assert_eq!(out, want, "{why}");
        assert_eq!(
            h.forward(&dg, 2, &mut ok, &mut leg),
            Err(Drop::UnknownId),
            "{why}"
        );
        assert!(!h.alive(&queued.ticket), "{why}: discarded at the flush");
        assert_eq!(h.sets(), 0);
    }
}

/// §7's timers (EN14): unused for 300 seconds; a peer with no session of any kind for 30.
/// And §5: `RELAY_SIZE` to both when the figure changes (EV7's last part).
#[test]
fn idle_sets_and_absent_peers_die_and_sizes_follow() {
    let mut w = World::three();
    w.size.insert(A, 1232);
    w.size.insert(B, 1232);
    let (mut h, ga, _) = hub_with_set(&w, 1);
    let Frame::Grant { size, set_no, .. } = ga else {
        unreachable!()
    };
    assert_eq!(size, 1232, "legs just validated");
    w.size.insert(A, 1472);
    assert!(
        h.tick(1_000, &w).is_empty(),
        "one leg confirmed: still 1232"
    );
    w.size.insert(B, 1472);
    let out = h.tick(2_000, &w);
    assert_eq!(
        out,
        vec![
            (
                A,
                Frame::Size {
                    peer: B,
                    size: 1440,
                    set_no
                }
            ),
            (
                B,
                Frame::Size {
                    peer: A,
                    size: 1440,
                    set_no
                }
            )
        ]
    );
    // Idle.
    assert!(h.tick(299_999, &w).is_empty());
    let out = h.tick(300_000, &w);
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!(h.sets(), 0);
    // No session of any kind for 30 seconds: the other peer is told.
    let mut rng = Seq(50);
    let out = h.frame(&A, true, &open(2, B, 1), 400_000, &w, &mut rng);
    let (set_no, _) = ids_of(&grant_to(&out, A));
    w.any.remove(&A);
    assert!(h.tick(400_001, &w).is_empty());
    assert!(h.tick(430_000, &w).is_empty(), "29.999 s");
    assert_eq!(
        h.tick(430_001, &w),
        vec![(B, Frame::Close { peer: A, set_no })]
    );
}

/// §6, draft 23: the largest datagram the hub forwards, which its link's queue must hold:
/// the largest live set's figure (§5) and the envelope's 10 bytes, the floor's with no
/// set. It follows each set made, resized and deleted.
#[test]
fn the_largest_forwarded_size_follows_the_sets() {
    let mut w = World::three();
    w.size.insert(A, 8944);
    w.size.insert(B, 1232);
    w.size.insert(C, 8944);
    let mut rng = Seq(0);
    assert_eq!(
        Hub::new(hub::Config::default(), &mut rng).largest_forwarded(),
        1242
    );
    let (mut h, _, _) = hub_with_set(&w, 1);
    assert_eq!(h.largest_forwarded(), 1242, "A and B: 1232");
    let mut rng = Seq(100);
    let out = h.frame(&C, true, &open(3, A, 1), 10, &w, &mut rng);
    let (ca, _) = ids_of(&grant_to(&out, C));
    assert_eq!(h.largest_forwarded(), 4010, "C and A, both legs 8944: 4000");
    w.size.insert(B, 1472);
    assert_eq!(h.tick(1_000, &w).len(), 2, "A and B's figure to 1440");
    assert_eq!(h.largest_forwarded(), 4010);
    w.size.insert(C, 1472);
    assert_eq!(h.tick(2_000, &w).len(), 2, "C and A's figure to 1440");
    assert_eq!(h.largest_forwarded(), 1450, "both sets at 1440");
    let out = h.frame(
        &C,
        true,
        &Frame::Close {
            peer: A,
            set_no: ca,
        },
        3_000,
        &w,
        &mut rng,
    );
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(h.sets(), 1);
    assert_eq!(h.largest_forwarded(), 1450, "A and B's still");
    assert_eq!(h.tick(300_000, &w).len(), 2, "A and B's set idle");
    assert_eq!(h.sets(), 0);
    assert_eq!(h.largest_forwarded(), 1242, "no set: the floor's");
}

/// §5 and §6 (drafts 24 and 26): each set's bucket is never shallower than one datagram of
/// the largest size the hub forwards on that set, `max(figure + 10, 1322)`, whatever
/// `relay-depth` is set to; each set by its own figure. Set 1,000 deep, two sets with
/// figures 1232 and 4000 have buckets of 1,322 and 4,010; a setting above both floors is
/// used as it is.
#[test]
fn each_sets_bucket_is_never_shallower_than_its_own_largest_datagram() {
    let mut w = World::three();
    w.size.insert(A, 8944);
    w.size.insert(B, 8944);
    w.size.insert(C, 1232);
    let mut rng = Seq(0);
    let cfg = hub::Config {
        depth: 1_000,
        ..hub::Config::default()
    };
    let mut h = Hub::new(cfg, &mut rng);
    h.frame(&A, true, &open(7, B, 1), 0, &w, &mut rng);
    h.frame(&A, true, &open(8, C, 1), 0, &w, &mut rng);
    let depth = |h: &Hub, a: &PeerId, b: &PeerId| {
        h.set_list()
            .iter()
            .find(|s| (s.lo, s.hi) == if a < b { (*a, *b) } else { (*b, *a) })
            .map(|s| s.depth)
    };
    assert_eq!(depth(&h, &A, &B), Some(4_010), "figure 4000");
    assert_eq!(
        depth(&h, &A, &C),
        Some(1_322),
        "figure 1232: step 5's floor"
    );
    // C's leg rises to 1472: that set's figure, and its bucket, follow; A and B's don't.
    w.size.insert(C, 1472);
    h.tick(1_000, &w);
    assert_eq!(depth(&h, &A, &C), Some(1_450));
    assert_eq!(depth(&h, &A, &B), Some(4_010));
    let cfg = hub::Config::default();
    let mut h = Hub::new(cfg, &mut rng);
    h.frame(&A, true, &open(7, B, 1), 0, &w, &mut rng);
    assert_eq!(
        depth(&h, &A, &B),
        Some(cfg.depth),
        "a setting above its floor"
    );
}

/// §2: a new id differs from every live one (drawn again).
#[test]
fn ids_are_never_repeated_while_live() {
    let w = World::three();
    let mut rng = Repeat(0, false);
    let mut h = Hub::new(hub::Config::default(), &mut rng);
    let out = h.frame(&A, true, &open(1, B, 4), 0, &w, &mut rng);
    let (_, ids) = ids_of(&grant_to(&out, A));
    let mut all: Vec<PathId> = ids.iter().flat_map(|(s, r)| [*s, *r]).collect();
    let n = all.len();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), n);
}

/// `RELAY_CLOSE` from a peer: only the set with that `set_no` (EN18), and the hub tells
/// the other peer.
#[test]
fn a_peers_close_applies_to_its_set_only() {
    let w = World::three();
    let (mut h, ga, _) = hub_with_set(&w, 1);
    let (set_no, _) = ids_of(&ga);
    let mut rng = Seq(9);
    let old = SetNo([0; 8]);
    assert!(
        h.frame(
            &A,
            true,
            &Frame::Close {
                peer: B,
                set_no: old
            },
            1,
            &w,
            &mut rng
        )
        .is_empty()
    );
    assert_eq!(h.sets(), 1);
    let out = h.frame(&A, true, &Frame::Close { peer: B, set_no }, 1, &w, &mut rng);
    assert_eq!(out, vec![(B, Frame::Close { peer: A, set_no })]);
    assert_eq!(h.sets(), 0);
}

// ----- the member's side --------------------------------------------------------------

/// EN9: a grant on a session with a member (ignored); naming a peer the receiver may not
/// talk to, or whose relayed lease is out (control-only), or with `size` 20: `RELAY_CLOSE`
/// and nothing kept. EN28: then the lease is back and the member opens itself.
#[test]
fn a_member_checks_a_grant() {
    let p = RustCrypto;
    let w = World::three();
    let (_, ga, _) = hub_with_set(&w, 1);
    let (set_no, _) = ids_of(&ga);
    let mut m = Member::new();
    let (c, out) = m.frame(&p, &H, false, &ga, 0, &Lets(true));
    assert_eq!(
        (c, out.len()),
        (Change::None, 0),
        "on a member's session: ignored"
    );
    let (c, out) = m.frame(&p, &H, true, &ga, 0, &Lets(false));
    assert_eq!(c, Change::None);
    assert_eq!(out, vec![(H, Frame::Close { peer: B, set_no })]);
    let Frame::Grant {
        req,
        peer,
        lanes,
        set_no,
        ids,
        ..
    } = ga
    else {
        unreachable!()
    };
    let small = Frame::Grant {
        req,
        peer,
        lanes,
        size: 20,
        set_no,
        ids,
    };
    let (_, out) = m.frame(&p, &H, true, &small, 0, &Lets(true));
    assert_eq!(out, vec![(H, Frame::Close { peer: B, set_no })]);
    assert!(m.held(&H, &B).is_none());
    // EN28: the lease is back and the path is needed.
    let out = m.want(&H, &B, 2, 10);
    assert!(
        matches!(out.as_slice(), [(h, Frame::Open { peer, lanes: 2, .. })] if *h == H && *peer == B)
    );
}

/// EN18, EN19 and §3's ordering: the same `set_no` keeps the set, and says so (relay
/// draft 27: its paths in Probing start their schedule again); an older counter from
/// the same hub process is ignored; another process's grant replaces the set; a close or
/// a size with the previous set's number is ignored.
#[test]
fn grants_closes_and_sizes_follow_the_set_number() {
    let p = RustCrypto;
    let w = World::three();
    let (_, ga, _) = hub_with_set(&w, 1);
    let mut m = Member::new();
    let (c, _) = m.frame(&p, &H, true, &ga, 0, &Lets(true));
    let Change::Stored {
        replaced: false,
        set,
        ..
    } = c
    else {
        panic!("{c:?}")
    };
    let (c, _) = m.frame(&p, &H, true, &ga, 1, &Lets(true));
    assert_eq!(c, Change::Repeated { hub: H, peer: B }, "EN19");
    assert_eq!(m.held(&H, &B), Some(set), "the set kept as it was");
    let Frame::Grant {
        req,
        peer,
        lanes,
        size,
        set_no,
        ids,
    } = ga
    else {
        unreachable!()
    };
    let mut older = set_no;
    older.0[4..].copy_from_slice(&(set_no.counter() - 1).to_le_bytes());
    let (c, _) = m.frame(
        &p,
        &H,
        true,
        &Frame::Grant {
            req,
            peer,
            lanes,
            size,
            set_no: older,
            ids,
        },
        2,
        &Lets(true),
    );
    assert_eq!(c, Change::None, "an old grant arriving late");
    assert_eq!(m.counters().grant_old, 1);
    // A hub restart: another process, a lower counter, replaces it (EN15).
    let restarted = SetNo([9, 9, 9, 9, 1, 0, 0, 0]);
    let (c, _) = m.frame(
        &p,
        &H,
        true,
        &Frame::Grant {
            req,
            peer,
            lanes,
            size,
            set_no: restarted,
            ids,
        },
        3,
        &Lets(true),
    );
    assert!(matches!(c, Change::Stored { replaced: true, .. }), "{c:?}");
    // EN18: the previous set's close and size are ignored.
    let (c, _) = m.frame(
        &p,
        &H,
        true,
        &Frame::Close { peer: B, set_no },
        4,
        &Lets(true),
    );
    assert_eq!(c, Change::None);
    let (c, _) = m.frame(
        &p,
        &H,
        true,
        &Frame::Size {
            peer: B,
            size: 4000,
            set_no,
        },
        4,
        &Lets(true),
    );
    assert_eq!(c, Change::None);
    assert_eq!(m.held(&H, &B).unwrap().set_no, restarted);
    let (c, _) = m.frame(
        &p,
        &H,
        true,
        &Frame::Size {
            peer: B,
            size: 1440,
            set_no: restarted,
        },
        5,
        &Lets(true),
    );
    assert_eq!(
        c,
        Change::Size {
            hub: H,
            peer: B,
            size: 1440
        }
    );
    let (c, _) = m.frame(
        &p,
        &H,
        true,
        &Frame::Close {
            peer: B,
            set_no: restarted,
        },
        6,
        &Lets(true),
    );
    assert_eq!(c, Change::Erased { hub: H, peer: B });
    assert_eq!(set.lanes, 1);
}

/// §4 peer step 2 and §5: an inbound envelope's id names hub, peer and lane, and its
/// source's name; a reply to that name goes under this member's `send_id` for that lane;
/// what this member sends goes under its `send_id`, named for the receiver.
#[test]
fn a_member_names_its_paths_and_routes_replies() {
    let p = RustCrypto;
    let w = World::three();
    let (_, ga, gb) = hub_with_set(&w, 2);
    let mut ma = Member::new();
    let mut mb = Member::new();
    ma.frame(&p, &H, true, &ga, 0, &Lets(true));
    mb.frame(&p, &H, true, &gb, 0, &Lets(true));
    let (send_a, name_at_a) = ma.outbound(&p, &H, &B, 1).unwrap();
    // B receives A's envelope under that id: it names A, lane 1, and the same 16 bytes
    // (the name of a path is the same at both ends: hub, the peer the set names at that
    // end, the id).
    let (peer, lane, name_at_b) = mb.inbound(&H, &send_a).unwrap();
    assert_eq!((peer, lane), (A, 1));
    assert_eq!(name_at_b, k5net_relay::name::name(&p, &H, &A, &send_a));
    assert_eq!(name_at_a, k5net_relay::name::name(&p, &H, &B, &send_a));
    // B's reply to that name goes under B's send_id for lane 1.
    let (hub, to, l, id) = mb.route(&name_at_b).unwrap();
    assert_eq!((hub, to, l), (H, A, 1));
    assert_eq!(
        Some((id, k5net_relay::name::name(&p, &H, &A, &id))),
        mb.outbound(&p, &H, &A, 1)
    );
    // EN10: an id it was never granted.
    assert!(mb.inbound(&H, &PathId([0xEE; 8])).is_none());
    assert!(
        ma.outbound(&p, &H, &B, 2).is_none(),
        "no lane 2 in a set of 2"
    );
}

/// §3's triggers: a request is resent at 1, 2 and 4 seconds and then given up; EN16 (a
/// lost grant, a path never Validated: Probing for 10 s with the hub path Validated
/// re-opens, then 10, 20 and 40 s after that first, and every 60 s); EN25 (no open on a rekey); EN26 (a gap: re-open every pair); a refusal with
/// code 3 waits 10 s, doubling.
#[test]
fn a_member_opens_when_the_rules_say() {
    let p = RustCrypto;
    let mut m = Member::new();
    let none = |_: &PeerId, _: &PeerId| None;
    let hub_ok = |_: &PeerId| true;
    assert_eq!(m.want(&H, &B, 8, 0).len(), 1, "lanes asked are at most 4");
    let Frame::Open { lanes, .. } = m.want(&H, &C, 2, 0)[0].1 else {
        panic!()
    };
    assert_eq!(lanes, 2);
    assert!(m.want(&H, &B, 4, 0).is_empty(), "a request in flight");
    let mut sent = Vec::new();
    for t in (0..=20_000).step_by(100) {
        for (_, f) in m.tick(t, &Lets(true), &none, &hub_ok) {
            if let Frame::Open { peer: B, .. } = f {
                sent.push(t);
            }
        }
    }
    assert_eq!(
        sent,
        vec![1_000, 3_000, 7_000],
        "resent at 1, 2 and 4 s, then given up"
    );
    // EN26: a session with the hub after a gap re-opens every wanted pair; EN25: a rekey
    // doesn't.
    assert!(m.hub_session(&H, true, 21_000, &Lets(true)).is_empty());
    assert_eq!(m.hub_session(&H, false, 21_000, &Lets(true)).len(), 2);
    // A grant for B, then its path stays in Probing.
    let w = World::three();
    let (_, ga, _) = hub_with_set(&w, 1);
    let ga = match ga {
        Frame::Grant {
            peer: _,
            req,
            lanes,
            size,
            set_no,
            ids,
        } => Frame::Grant {
            req,
            peer: B,
            lanes,
            size,
            set_no,
            ids,
        },
        f => f,
    };
    m.frame(&p, &H, true, &ga, 21_100, &Lets(true));
    let probing = |h: &PeerId, q: &PeerId| {
        (*h == H && *q == B).then_some(Stuck {
            since: Some(22_000),
            worked: false,
        })
    };
    let mut opens = Vec::new();
    for t in (21_200..=200_000).step_by(100) {
        for (_, f) in m.tick(t, &Lets(true), &probing, &hub_ok) {
            if let Frame::Open { peer: B, req, .. } = f {
                opens.push((t, req));
            }
        }
    }
    // Re-opens are told from their resends by a request number not seen before. The
    // rule: offsets from the first open, 0, 10, 20, 40, 100, 160 s; read as
    // gaps between opens they would fall at 32, 42, 62, 102 and 162 s.
    let mut seen = HashSet::new();
    let first: Vec<u64> = opens
        .iter()
        .filter(|o| seen.insert(o.1))
        .map(|o| o.0)
        .collect();
    assert_eq!(
        first,
        vec![32_000, 42_000, 52_000, 72_000, 132_000, 192_000],
        "offsets from the first, not gaps: {opens:?}"
    );
    assert!(
        opens.iter().all(|o| o.0 >= 32_000),
        "not before 10 s in Probing: {opens:?}"
    );
    // A refusal with code 3 to the newest request: the next need waits 10 s.
    let mut m = Member::new();
    let req = match m.want(&H, &B, 1, 0)[0].1 {
        Frame::Open { req, .. } => req,
        _ => unreachable!(),
    };
    m.frame(
        &p,
        &H,
        true,
        &Frame::Refuse {
            req,
            code: Code::NoSession,
        },
        100,
        &Lets(true),
    );
    assert!(m.want(&H, &B, 1, 5_000).is_empty());
    let r2 = match m.want(&H, &B, 1, 10_100)[0].1 {
        Frame::Open { req, .. } => req,
        _ => unreachable!(),
    };
    m.frame(
        &p,
        &H,
        true,
        &Frame::Refuse {
            req: r2,
            code: Code::Limit,
        },
        10_200,
        &Lets(true),
    );
    assert!(m.want(&H, &B, 1, 30_100).is_empty(), "20 s now");
    assert_eq!(m.want(&H, &B, 1, 30_200).len(), 1);
}

/// The member's re-opens of one set over a run of ticks every 100 ms, `probing` and
/// `hub_ok` as the daemon would say at each: the times of the opens for B at H that were
/// not resends (a request number not seen before).
fn reopens(
    m: &mut Member,
    from: u64,
    to: u64,
    probing: &dyn Fn(u64) -> Option<Stuck>,
    hub_ok: &dyn Fn(u64) -> bool,
) -> Vec<u64> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for t in (from..=to).step_by(100) {
        let st = probing(t);
        let ok = hub_ok(t);
        let p = move |h: &PeerId, q: &PeerId| if *h == H && *q == B { st } else { None };
        let o = move |h: &PeerId| *h != H || ok;
        for (hub, f) in m.tick(t, &Lets(true), &p, &o) {
            if let (H, Frame::Open { req, peer: B, .. }) = (hub, f)
                && seen.insert(req)
            {
                out.push(t);
            }
        }
    }
    out
}

/// A member holding a set for B at H, granted at 1 s.
fn member_with_set() -> Member {
    let p = RustCrypto;
    let w = World::three();
    let (_, ga, _) = hub_with_set(&w, 1);
    let mut m = Member::new();
    assert_eq!(m.want(&H, &B, 1, 0).len(), 1);
    m.frame(&p, &H, true, &ga, 1_000, &Lets(true));
    assert!(m.held(&H, &B).is_some());
    m
}

/// Relay draft 10, §3's third case (EN15): a relayed path that has been Validated since
/// the grant and goes to Probing, with the hub path Validated, re-opens AT ONCE, in that
/// tick; then 10, 20 and 40 s after that first, and every 60 s. A path never Validated since its
/// grant keeps the 10 seconds (EN16, above). At most one such open for a set in any 10
/// seconds: a path that goes up and down asks no more often than it did before.
#[test]
fn a_relayed_path_that_worked_reopens_at_once_and_at_most_once_in_ten_seconds() {
    // EN15: Validated until 30 s, then in Probing for good.
    let mut m = member_with_set();
    let st = |t: u64| {
        (t >= 30_000).then_some(Stuck {
            since: Some(30_000),
            worked: true,
        })
    };
    let got = reopens(&mut m, 1_100, 200_000, &st, &|_| true);
    assert_eq!(
        got,
        vec![30_000, 40_000, 50_000, 70_000, 130_000, 190_000],
        "at once, then 10, 20 and 40 s after the first, and every 60 s"
    );
    // Up and down: Validated again at 31 s, Probing again at 32 s (a new run): the second
    // run's at-once open waits for the 10 seconds since the first.
    let mut m = member_with_set();
    let st = |t: u64| match t {
        30_000..31_000 => Some(Stuck {
            since: Some(30_000),
            worked: true,
        }),
        32_000.. => Some(Stuck {
            since: Some(32_000),
            worked: true,
        }),
        _ => None,
    };
    let got = reopens(&mut m, 1_100, 70_000, &st, &|_| true);
    assert_eq!(
        got,
        vec![30_000, 40_000, 50_000, 60_000],
        "never two within 10 s: the new run's first waits until 40 s, and its offsets \
         run from then"
    );
    // A path that flaps every 2 s asks once in 10 s, no more.
    let mut m = member_with_set();
    let st = |t: u64| {
        let since = t - t % 2_000;
        (t % 2_000 < 1_000).then_some(Stuck {
            since: Some(since),
            worked: true,
        })
    };
    let got = reopens(&mut m, 20_000, 80_000, &st, &|_| true);
    assert!(
        got.windows(2).all(|w| w[1] - w[0] >= 10_000),
        "at most one in 10 s: {got:?}"
    );
    assert_eq!(got.first(), Some(&20_000), "{got:?}");
}

/// Relay draft 10, §3's fourth case (EN31): the hub path is NOT Validated when a relayed
/// path that worked goes to Probing: one open is handed over at once (to K5P, where it
/// waits for a path, sealed, and `DEAD_AFTER` runs), for one pair at that hub, not resent
/// (it waits in K5P; one is enough), and no other while the hub path stays down; when the hub path is Validated again the third
/// case covers the pairs, subject to the 10 seconds. A path that never worked hands
/// nothing over.
#[test]
fn the_open_is_handed_over_while_the_hub_path_is_down() {
    let p = RustCrypto;
    // The hub path down from 29 s, the relayed path (worked) in Probing from 30 s; the
    // hub path Validated again at 50 s.
    let mut m = member_with_set();
    let st = |t: u64| match t {
        30_000..50_000 => Some(Stuck {
            since: None,
            worked: true,
        }),
        50_000.. => Some(Stuck {
            since: Some(50_000),
            worked: true,
        }),
        _ => None,
    };
    let ok = |t: u64| !(29_000..50_000).contains(&t);
    let got = reopens(&mut m, 1_100, 69_000, &st, &ok);
    assert_eq!(
        got,
        vec![30_000, 50_000, 60_000],
        "handed over at once; then the third case when the hub path is back"
    );
    // Two pairs at the hub: one open for one of them, not one each.
    let w = World::three();
    let (_, ga, _) = hub_with_set(&w, 1);
    let mut m = member_with_set();
    let gc = match ga {
        Frame::Grant {
            req,
            lanes,
            size,
            ids,
            ..
        } => Frame::Grant {
            req,
            peer: C,
            lanes,
            size,
            set_no: SetNo([0x77; 8]),
            ids,
        },
        f => f,
    };
    m.frame(&p, &H, true, &gc, 1_000, &Lets(true));
    assert!(m.held(&H, &C).is_some());
    let both = |_: &PeerId, _: &PeerId| {
        Some(Stuck {
            since: None,
            worked: true,
        })
    };
    let down = |_: &PeerId| false;
    let mut opens = 0;
    for t in (30_000..=40_000).step_by(100) {
        // Only new requests count (resends of the one handed over are K5P's to carry).
        for (_, f) in m.tick(t, &Lets(true), &both, &down) {
            if let Frame::Open { .. } = f
                && t == 30_000
            {
                opens += 1;
            }
        }
    }
    assert_eq!(opens, 1, "one open for the hub, not one per pair");
    // A path that never worked: nothing while the hub path is down.
    let mut m = member_with_set();
    let st = |t: u64| {
        (t >= 30_000).then_some(Stuck {
            since: None,
            worked: false,
        })
    };
    assert!(reopens(&mut m, 1_100, 60_000, &st, &|_| false).is_empty());
}

/// §3 for the peer that did not open the set: B holds the set A asked for, so
/// it wants that pair relayed through the hub as A does. After a gap B's new session with
/// the hub opens it again at once (never on a rekey), and its path in Probing for 10 s
/// re-opens it on the 10-second rule. A close from the hub ends that want with the set;
/// a pair B asked for itself stays wanted after a close.
#[test]
fn the_peer_that_did_not_ask_opens_again_too() {
    let p = RustCrypto;
    let w = World::three();
    let (_, _, gb) = hub_with_set(&w, 2);
    let (set_no, _) = ids_of(&gb);
    let mut b = Member::new();
    let none = |_: &PeerId, _: &PeerId| None;
    let hub_ok = |_: &PeerId| true;
    assert!(
        b.hub_session(&H, false, 0, &Lets(true)).is_empty(),
        "nothing held or wanted yet"
    );
    b.frame(&p, &H, true, &gb, 100, &Lets(true));
    assert!(b.held(&H, &A).is_some());
    assert!(
        b.tick(5_000, &Lets(true), &none, &hub_ok).is_empty(),
        "no request of B's own to resend"
    );
    assert!(
        b.hub_session(&H, true, 6_000, &Lets(true)).is_empty(),
        "never on a rekey"
    );
    let after_gap = b.hub_session(&H, false, 7_000, &Lets(true));
    assert_eq!(after_gap.len(), 1, "{after_gap:?}");
    match after_gap[0] {
        (h, Frame::Open { req, peer, lanes }) => {
            assert_eq!((h, peer, lanes), (H, A, 2));
            assert_ne!(req, 0);
        }
        ref f => panic!("not an open: {f:?}"),
    }
    // The same grant answers it; then the path stays in Probing from 20 s.
    b.frame(&p, &H, true, &gb, 7_100, &Lets(true));
    let probing = |h: &PeerId, q: &PeerId| {
        (*h == H && *q == A).then_some(Stuck {
            since: Some(20_000),
            worked: false,
        })
    };
    let mut opens = Vec::new();
    for t in (7_200..=40_000).step_by(100) {
        for (_, f) in b.tick(t, &Lets(true), &probing, &hub_ok) {
            if let Frame::Open { peer: A, .. } = f {
                opens.push(t);
            }
        }
    }
    assert_eq!(opens.first(), Some(&30_000), "10 s in Probing: {opens:?}");
    // The hub closes the set: B no longer wants the pair.
    b.frame(
        &p,
        &H,
        true,
        &Frame::Close { peer: A, set_no },
        41_000,
        &Lets(true),
    );
    assert!(b.held(&H, &A).is_none());
    assert!(
        b.hub_session(&H, false, 42_000, &Lets(true)).is_empty(),
        "the want went with the set"
    );
    assert!(b.tick(100_000, &Lets(true), &none, &hub_ok).is_empty());
    // A pair B asked for itself is still wanted after a close.
    let req = match b.want(&H, &C, 1, 50_000)[0].1 {
        Frame::Open { req, .. } => req,
        _ => unreachable!(),
    };
    let w3 = World::three();
    let mut rng = Seq(100);
    let mut h = Hub::new(hub::Config::default(), &mut rng);
    let out = h.frame(&B, true, &open(req, C, 1), 50_100, &w3, &mut rng);
    let g = grant_to(&out, B);
    let (set_c, _) = ids_of(&g);
    b.frame(&p, &H, true, &g, 50_200, &Lets(true));
    assert!(b.held(&H, &C).is_some());
    b.frame(
        &p,
        &H,
        true,
        &Frame::Close {
            peer: C,
            set_no: set_c,
        },
        50_300,
        &Lets(true),
    );
    assert!(b.held(&H, &C).is_none());
    assert_eq!(
        b.hub_session(&H, false, 60_000, &Lets(true)).len(),
        1,
        "B's own want stays"
    );
}

/// EN23 and §7's peer rules: its `admit` for a hub stops, every set there goes; it stops
/// admitting a peer, every set naming it goes, with `RELAY_CLOSE` to each hub.
#[test]
fn a_member_erases_what_its_own_state_ends() {
    let p = RustCrypto;
    let w = World::three();
    let (_, ga, _) = hub_with_set(&w, 1);
    let (set_no, _) = ids_of(&ga);
    let h2 = [0x51; 16];
    let mut m = Member::new();
    m.frame(&p, &H, true, &ga, 0, &Lets(true));
    m.frame(&p, &h2, true, &ga, 0, &Lets(true));
    assert_eq!(m.hub_gone(&h2), vec![B]);
    assert!(m.held(&h2, &B).is_none());
    assert_eq!(m.peer_gone(&B), vec![(H, Frame::Close { peer: B, set_no })]);
    assert!(m.held(&H, &B).is_none());
}

/// A random source that gives `first` for the hub's 4 process bytes, then `ids`' bytes in
/// turn, one byte value an id (`§9`'s fixed-randomness hub: `42…`, `43…`, ...).
struct Script {
    first: Vec<[u8; 4]>,
    ids: Vec<u8>,
}
impl Random for Script {
    fn fill(&mut self, buf: &mut [u8]) {
        if buf.len() == 4 {
            buf.copy_from_slice(&self.first.remove(0));
        } else {
            buf.fill(self.ids.remove(0));
        }
    }
}

/// Draft 6, §2 and §9: `set_no` is the process's 4 bytes, then a little-endian counter
/// whose first value is the hub's; §9's hub starts at `0x44444444`, so its first set is
/// `44…` and the next `44444444 45444444`; ids in §9's order.
#[test]
fn the_set_number_counts_up_little_endian_from_the_hubs_choice() {
    let w = World::three();
    let mut rng = Script {
        first: vec![[0x44; 4]],
        ids: vec![0x42, 0x43, 0x45, 0x46, 0x47, 0x48],
    };
    let mut h = Hub::with_first_counter(hub::Config::default(), &mut rng, 0x4444_4444);
    let out = h.frame(&A, true, &open(7, B, 2), 0, &w, &mut rng);
    let (set_no, ids) = ids_of(&grant_to(&out, A));
    assert_eq!(set_no, SetNo([0x44; 8]));
    assert_eq!(
        ids,
        vec![
            (PathId([0x42; 8]), PathId([0x43; 8])),
            (PathId([0x45; 8]), PathId([0x46; 8]))
        ],
        "lane by lane, the asker's direction first"
    );
    let out = h.frame(&A, true, &open(8, C, 1), 0, &w, &mut rng);
    let (next, ids) = ids_of(&grant_to(&out, A));
    assert_eq!(
        next,
        SetNo([0x44, 0x44, 0x44, 0x44, 0x45, 0x44, 0x44, 0x44])
    );
    assert_eq!(ids, vec![(PathId([0x47; 8]), PathId([0x48; 8]))]);
}

/// Draft 6, §2: after the counter's last value (2^32 - 1) the hub draws 4 new random
/// bytes before its next set; a member that holds the last set takes the next one as
/// another process's (§3), not as an old grant.
#[test]
fn a_used_up_counter_draws_new_process_bytes() {
    let p = RustCrypto;
    let w = World::three();
    let mut rng = Script {
        // The first redraw repeats the old bytes and is drawn again.
        first: vec![[1, 2, 3, 4], [1, 2, 3, 4], [5, 6, 7, 8]],
        ids: (0x50..0x60).collect(),
    };
    let mut h = Hub::with_first_counter(hub::Config::default(), &mut rng, u32::MAX - 1);
    let mut m = Member::new();
    let out = h.frame(&A, true, &open(1, B, 1), 0, &w, &mut rng);
    let (n1, _) = ids_of(&grant_to(&out, A));
    assert_eq!(n1.process(), [1, 2, 3, 4]);
    assert_eq!(n1.counter(), u32::MAX - 1);
    let out = h.frame(&A, true, &open(2, C, 1), 0, &w, &mut rng);
    let ga = grant_to(&out, A);
    let (n2, _) = ids_of(&ga);
    assert_eq!((n2.process(), n2.counter()), ([1, 2, 3, 4], u32::MAX));
    let (c, _) = m.frame(&p, &H, true, &ga, 0, &Lets(true));
    assert!(
        matches!(
            c,
            Change::Stored {
                replaced: false,
                ..
            }
        ),
        "{c:?}"
    );
    // The set of {A, C} dies; the next set has new process bytes and counts from 0.
    let out = h.frame(
        &A,
        true,
        &Frame::Close {
            peer: C,
            set_no: n2,
        },
        1,
        &w,
        &mut rng,
    );
    assert_eq!(
        out,
        vec![(
            C,
            Frame::Close {
                peer: A,
                set_no: n2
            }
        )]
    );
    let out = h.frame(&A, true, &open(3, C, 1), 2, &w, &mut rng);
    let ga = grant_to(&out, A);
    let (n3, _) = ids_of(&ga);
    assert_eq!((n3.process(), n3.counter()), ([5, 6, 7, 8], 0));
    let (c, _) = m.frame(&p, &H, true, &ga, 3, &Lets(true));
    assert!(matches!(c, Change::Stored { replaced: true, .. }), "{c:?}");
    assert_eq!(m.held(&H, &C).unwrap().set_no, n3);
}

/// The grant `ga` (to A, naming B) with another set number (its counter `counter`, the
/// same hub process) and request number `req`.
fn regrant(ga: &Frame, counter: u32, req: u32) -> Frame {
    let Frame::Grant {
        peer,
        lanes,
        size,
        set_no,
        ids,
        ..
    } = *ga
    else {
        panic!("not a grant: {ga:?}")
    };
    let mut n = set_no.0;
    n[4..].copy_from_slice(&counter.to_le_bytes());
    Frame::Grant {
        req,
        peer,
        lanes,
        size,
        set_no: SetNo(n),
        ids,
    }
}

/// The request number of the open a member just sent for B.
fn req_of(out: &[(PeerId, Frame)]) -> u32 {
    match out {
        [(h, Frame::Open { req, peer, .. })] if *h == H && *peer == B => *req,
        other => panic!("not one open for B at H: {other:?}"),
    }
}

/// Relay draft 12: a grant that comes while the relayed lease is out is closed, and
/// NOTHING of the pair is kept: not the new set, and not a set it held before (an orphan
/// the hub no longer forwards on, or holds under that number, which the close ends).
#[test]
fn a_grant_while_the_lease_is_out_leaves_no_orphan_set() {
    let p = RustCrypto;
    let w = World::three();
    let (_, ga, _) = hub_with_set(&w, 1);
    for same_number in [true, false] {
        let mut m = Member::new();
        m.want(&H, &B, 1, 0);
        let (c, _) = m.frame(&p, &H, true, &ga, 1_000, &Lets(true));
        assert!(matches!(c, Change::Stored { .. }), "{c:?}");
        let g = if same_number {
            ga
        } else {
            regrant(&ga, 0x99, 0)
        };
        let Frame::Grant { set_no, .. } = g else {
            unreachable!()
        };
        let (c, out) = m.frame(&p, &H, true, &g, 2_000, &Lets(false));
        assert_eq!(
            out,
            vec![(H, Frame::Close { peer: B, set_no })],
            "the grant closed (same number: {same_number})"
        );
        assert_eq!(c, Change::Erased { hub: H, peer: B }, "{same_number}");
        assert!(
            m.held(&H, &B).is_none(),
            "no orphan (same number: {same_number})"
        );
    }
}

/// A member at H that needs a relayed path to B (relay draft 13's asker), given the
/// hub's grants and closes by hand.
struct Asker {
    m: Member,
    ga: Frame,
    counter: u32,
    /// Its request in flight.
    req: Option<u32>,
}

impl Asker {
    fn new() -> Asker {
        let w = World::three();
        let (_, ga, _) = hub_with_set(&w, 1);
        Asker {
            m: Member::new(),
            ga,
            counter: 0x100,
            req: None,
        }
    }

    /// It needs the path at `t`: true if that sent an open.
    fn need(&mut self, t: u64) -> bool {
        let out = self.m.want(&H, &B, 1, t);
        if out.is_empty() {
            return false;
        }
        self.req = Some(req_of(&out));
        true
    }

    /// It needs the path every second from `from` on: when the first open goes.
    fn first_open(&mut self, from: u64) -> u64 {
        (from..from + 700_000)
            .step_by(1_000)
            .find(|t| self.need(*t))
            .expect("an open within 700 s")
    }

    /// A grant of a new set at `t`, naming its request if `asked` (else 0, the other
    /// peer's open): stored. Its number.
    fn grant(&mut self, t: u64, asked: bool) -> SetNo {
        self.counter += 1;
        let req = if asked {
            self.req.take().expect("a request in flight")
        } else {
            0
        };
        let g = regrant(&self.ga, self.counter, req);
        let (c, out) = self.m.frame(&RustCrypto, &H, true, &g, t, &Lets(true));
        assert!(
            matches!(c, Change::Stored { .. }) && out.is_empty(),
            "{c:?}"
        );
        let Frame::Grant { set_no, .. } = g else {
            unreachable!()
        };
        set_no
    }

    /// The hub closes set `set_no` at `t`.
    fn close(&mut self, t: u64, set_no: SetNo) {
        let f = Frame::Close { peer: B, set_no };
        let (c, out) = self.m.frame(&RustCrypto, &H, true, &f, t, &Lets(true));
        assert_eq!((c, out.len()), (Change::Erased { hub: H, peer: B }, 0));
    }
}

/// Relay draft 13 at a member (EN33's timeline): A opens, the hub grants, B closes, the
/// hub closes to A 1 s after A's grant arrived; A needs the path again at once and every
/// second. A sends no open for 10 s after the close, then one; that set is closed within
/// 10 s of its grant too, and the next open is not sooner than 20 s after that close,
/// then 40, doubling to 10 minutes. A grant ends the waiting, whoever asked for it, and
/// the doubling goes on from where it was; a set that stood 10 s sets it back, and its
/// close carries no wait (EN34).
#[test]
fn en33_en34_a_set_closed_soon_after_its_grant_makes_the_asker_wait() {
    let mut a = Asker::new();
    assert!(a.need(0));
    let mut t = 0;
    let mut gaps = Vec::new();
    for _ in 0..8 {
        let set = a.grant(t, true);
        a.close(t + 1_000, set);
        let o = a.first_open(t + 1_000);
        gaps.push((o - (t + 1_000)) / 1_000);
        t = o;
    }
    assert_eq!(
        gaps,
        vec![10, 20, 40, 80, 160, 320, 600, 600],
        "doubling to 10 minutes"
    );
    assert_eq!(a.m.counters().closed_unkept, 8);

    // A grant ends the waiting, one it did not ask for too; that set closed at once is
    // not its own and carries no wait; the doubling goes on (20 s, not 10).
    let mut a = Asker::new();
    assert!(a.need(0));
    let set = a.grant(0, true);
    a.close(1_000, set);
    assert!(!a.need(5_000), "waiting");
    let theirs = a.grant(6_000, false);
    a.close(7_000, theirs);
    assert_eq!(a.m.counters().closed_unkept, 1, "not its own set: no wait");
    assert_eq!(a.first_open(7_000), 7_000, "the grant ended the waiting");
    let set = a.grant(7_000, true);
    a.close(8_000, set);
    assert_eq!(
        a.first_open(8_000),
        28_000,
        "the doubling went on: a grant alone does not set it back"
    );

    // EN34: a set that stood 10 s or more (an idle set closed 300 s after its grant; one
    // closed 11 s after): the next need opens at once, and the doubling is back at 10 s.
    for stood in [300_000, 11_000, 10_000] {
        let mut a = Asker::new();
        assert!(a.need(0));
        let mut t = 0;
        for _ in 0..3 {
            let set = a.grant(t, true);
            a.close(t + 1_000, set);
            t = a.first_open(t + 1_000);
        }
        let set = a.grant(t, true);
        a.close(t + stood, set);
        assert_eq!(
            a.first_open(t + stood),
            t + stood,
            "stood {stood} ms: at once"
        );
        let set = a.grant(t + stood, true);
        a.close(t + stood + 1_000, set);
        assert_eq!(
            a.first_open(t + stood + 1_000),
            t + stood + 11_000,
            "stood {stood} ms: 10 s again"
        );
    }
    // 9.9 s is not 10: the close waits, and the doubling goes on.
    let mut a = Asker::new();
    assert!(a.need(0));
    let set = a.grant(0, true);
    a.close(9_900, set);
    assert_eq!(a.first_open(9_900), 19_900);
    let set = a.grant(19_900, true);
    a.close(29_800, set);
    assert_eq!(a.first_open(29_800), 49_800);
}

/// A peer this machine no longer admits (removed or suspended): its marks are forgotten.
struct NotAdmitted;
impl MemberView for NotAdmitted {
    fn relayed_ok(&self, _: &PeerId) -> bool {
        false
    }
    fn admitted(&self, _: &PeerId) -> bool {
        false
    }
    fn relayed_lease(&self, _: &PeerId) -> bool {
        false
    }
    fn lease_out_only(&self, _: &PeerId) -> bool {
        false
    }
}

/// `g` with its `size` set to `size`.
fn sized(g: &Frame, size: u16) -> Frame {
    let Frame::Grant {
        req,
        peer,
        lanes,
        set_no,
        ids,
        ..
    } = *g
    else {
        panic!("not a grant: {g:?}")
    };
    Frame::Grant {
        req,
        peer,
        lanes,
        size,
        set_no,
        ids,
    }
}

/// B, sent the grant `gb` (naming A) while its relayed lease for A is out: it closes it
/// and marks (H, A).
fn b_marked(gb: &Frame) -> Member {
    let mut b = Member::new();
    let (c, out) = b.frame(&RustCrypto, &H, true, gb, 0, &LeaseOut(true));
    assert_eq!(c, Change::None);
    assert!(
        matches!(out[..], [(H, Frame::Close { peer: A, .. })]),
        "{out:?}"
    );
    assert_eq!(b.marks(), &[(H, A)][..]);
    assert_eq!(b.counters().marked, 1);
    b
}

/// Relay draft 14, §3, "the peer that did not keep a grant opens when it can" (EN35 at
/// one member): a grant closed for one reason only, that the relayed lease for the peer
/// is out, marks the pair and the hub; when the lease holds again the member sends one
/// `RELAY_OPEN` for the pair to each marked hub it holds a normal session with and no
/// set at, with the lanes it offers, and forgets the marks. A grant closed for another
/// reason marks nothing; a peer no longer admitted, or a hub with no normal session,
/// loses its mark with no open; a restart loses them all (EN35 b).
#[test]
fn en35_a_grant_closed_for_the_lease_alone_is_opened_when_the_lease_is_back() {
    let p = RustCrypto;
    let w = World::three();
    let (_, _, gb) = hub_with_set(&w, 1);
    let yes = |_: &PeerId| true;

    // The lease back: one open, in that step; the mark forgotten; no second open. A
    // second grant closed for the pair there is counted, and the mark stays one.
    let mut b = b_marked(&gb);
    let (_, out) = b.frame(&p, &H, true, &regrant(&gb, 0x77, 0), 500, &LeaseOut(true));
    assert_eq!(out.len(), 1, "closed");
    assert_eq!(
        b.marks(),
        &[(H, A)][..],
        "one mark for the pair and the hub"
    );
    assert_eq!(b.counters().marked, 2);
    assert!(
        b.lease_back(&LeaseOut(true), 2, 1_000, &yes).is_empty(),
        "the lease still out"
    );
    assert_eq!(b.marks(), &[(H, A)][..], "kept while the lease is out");
    let out = b.lease_back(&LeaseOut(false), 2, 2_000, &yes);
    let req = match out[..] {
        [
            (
                H,
                Frame::Open {
                    peer: A,
                    lanes: 2,
                    req,
                },
            ),
        ] if req != 0 => req,
        ref o => panic!("{o:?}"),
    };
    assert!(b.marks().is_empty(), "the marks forgotten");
    assert_eq!(b.counters().lease_opens, 1);
    assert!(b.lease_back(&LeaseOut(false), 2, 3_000, &yes).is_empty());
    // Resent like any request with no answer (1 s later), then kept when granted: an
    // ordinary set, and B sends no second open.
    let none = |_: &PeerId, _: &PeerId| None;
    assert_eq!(
        b.tick(3_000, &Lets(true), &none, &yes),
        vec![(
            H,
            Frame::Open {
                req,
                peer: A,
                lanes: 2
            }
        )],
        "resent after 1 s"
    );
    let Frame::Grant {
        peer,
        lanes,
        size,
        set_no,
        ids,
        ..
    } = gb
    else {
        unreachable!()
    };
    let mut n = set_no.0;
    n[4] ^= 1;
    let kept = Frame::Grant {
        req,
        peer,
        lanes,
        size,
        set_no: SetNo(n),
        ids,
    };
    let (c, out) = b.frame(&p, &H, true, &kept, 5_500, &LeaseOut(false));
    assert!(
        matches!(c, Change::Stored { .. }) && out.is_empty(),
        "{c:?}"
    );
    for t in (6_000..60_000).step_by(1_000) {
        assert!(
            b.tick(t, &Lets(true), &none, &yes).is_empty(),
            "no second open at {t}"
        );
    }

    // Refused (code 4): one open, not a want. Not asked again by this rule, not on a
    // gap, and no wait of its own.
    for code in [Code::Limit, Code::NoSession, Code::NotAdmitted] {
        let mut b = b_marked(&gb);
        let req = match b.lease_back(&LeaseOut(false), 1, 1_000, &yes)[..] {
            [(H, Frame::Open { req, .. })] => req,
            ref o => panic!("{o:?}"),
        };
        b.frame(
            &p,
            &H,
            true,
            &Frame::Refuse { req, code },
            1_100,
            &LeaseOut(false),
        );
        assert!(b.is_idle(), "{code:?}: the pair is not wanted");
        assert!(
            b.hub_session(&H, false, 2_000, &Lets(true)).is_empty(),
            "{code:?}"
        );
        assert!(b.lease_back(&LeaseOut(false), 1, 3_000, &yes).is_empty());
    }
    // Its resends given up with no answer: the pair is not wanted either.
    let mut b = b_marked(&gb);
    assert_eq!(b.lease_back(&LeaseOut(false), 1, 0, &yes).len(), 1);
    let resends: usize = (1..=20)
        .map(|s| b.tick(s * 1_000, &Lets(true), &none, &yes).len())
        .sum();
    assert_eq!(resends, 3, "resent after 1, 2 and 4 s");
    assert!(b.is_idle(), "given up: not a want");
    assert!(b.hub_session(&H, false, 21_000, &Lets(true)).is_empty());

    // Marked only for the lease alone: a grant closed for its size, or because the
    // rules (or the roster) no longer let the two talk, marks nothing.
    let mut b = Member::new();
    let (_, out) = b.frame(&p, &H, true, &sized(&gb, 500), 0, &LeaseOut(true));
    assert_eq!(out.len(), 1, "closed");
    let (_, out) = b.frame(&p, &H, true, &gb, 0, &Lets(false));
    assert_eq!(out.len(), 1, "closed");
    assert!(b.marks().is_empty(), "not marked");
    assert!(b.lease_back(&LeaseOut(false), 1, 1_000, &yes).is_empty());

    // No normal session with the marked hub when the lease is back: no open, and the
    // mark is forgotten. A set already held for the pair there: the same.
    let mut b = b_marked(&gb);
    assert!(
        b.lease_back(&LeaseOut(false), 1, 1_000, &|_| false)
            .is_empty()
    );
    assert!(b.marks().is_empty());
    let mut b = b_marked(&gb);
    let (c, _) = b.frame(&p, &H, true, &kept, 500, &LeaseOut(false));
    assert!(matches!(c, Change::Stored { .. }), "{c:?}");
    assert!(b.lease_back(&LeaseOut(false), 1, 1_000, &yes).is_empty());
    assert!(b.marks().is_empty());

    // A peer removed or suspended: its marks are forgotten, by the view or by
    // `peer_gone`; the lease back later sends nothing.
    let mut b = b_marked(&gb);
    assert!(b.lease_back(&NotAdmitted, 1, 1_000, &yes).is_empty());
    assert!(b.marks().is_empty());
    let mut b = b_marked(&gb);
    b.peer_gone(&A);
    assert!(b.marks().is_empty());
    assert!(b.lease_back(&LeaseOut(false), 1, 1_000, &yes).is_empty());
    // A restart loses them all (EN35 b).
    let _ = b_marked(&gb);
    let mut b = Member::new();
    assert!(b.lease_back(&LeaseOut(false), 1, 1_000, &yes).is_empty());
}

/// Relay draft 16's view: this machine's `admit` for the peer is not no while `admitted`,
/// its relayed lease for the peer is out while `out`, and the rules let the two talk
/// while `talk`.
#[derive(Clone, Copy)]
struct View16 {
    admitted: bool,
    out: bool,
    talk: bool,
}
impl MemberView for View16 {
    fn relayed_ok(&self, _: &PeerId) -> bool {
        self.admitted && !self.out && self.talk
    }
    fn admitted(&self, _: &PeerId) -> bool {
        self.admitted
    }
    fn relayed_lease(&self, _: &PeerId) -> bool {
        !self.out
    }
    fn lease_out_only(&self, _: &PeerId) -> bool {
        self.admitted && self.out && self.talk
    }
}

/// Relay draft 16, §3's "the peer that did not keep a grant opens when it can" made exact
/// (EN35 c and d at one member): a change of the rules forgets no mark; in the step the
/// lease returns the open is sent only if the state lets the two talk, and the marks are
/// forgotten in that step either way; a mark is forgotten when this machine's own `admit`
/// for the peer becomes no, whatever the rules and the lease say then.
#[test]
fn draft16_a_mark_outlives_the_rules_and_goes_in_the_leases_step_either_way() {
    let w = World::three();
    let (_, _, gb) = hub_with_set(&w, 1);
    let yes = |_: &PeerId| true;
    let v = |admitted, out, talk| View16 {
        admitted,
        out,
        talk,
    };

    // (c) The rules go and come back while the lease is out: the mark is kept through
    // both, and the lease's return opens.
    let mut b = b_marked(&gb);
    assert!(
        b.lease_back(&v(true, true, false), 1, 1_000, &yes)
            .is_empty()
    );
    assert_eq!(b.marks(), &[(H, A)][..], "the rules gone: the mark kept");
    assert!(
        b.lease_back(&v(true, true, true), 1, 2_000, &yes)
            .is_empty()
    );
    assert_eq!(b.marks(), &[(H, A)][..], "the rules back: the mark kept");
    let out = b.lease_back(&v(true, false, true), 1, 3_000, &yes);
    assert!(
        matches!(out[..], [(H, Frame::Open { peer: A, .. })]),
        "the lease back: one open, {out:?}"
    );
    assert!(b.marks().is_empty());
    assert_eq!(b.counters().lease_opens, 1);

    // (d) The lease returns while the rules forbid the pair: no open, and the marks go in
    // that step; the rules back later open nothing.
    let mut b = b_marked(&gb);
    assert!(
        b.lease_back(&v(true, true, false), 1, 1_000, &yes)
            .is_empty()
    );
    assert_eq!(b.marks(), &[(H, A)][..], "the rules gone: the mark kept");
    assert!(
        b.lease_back(&v(true, false, false), 1, 2_000, &yes)
            .is_empty(),
        "no open while the rules forbid the pair"
    );
    assert!(b.marks().is_empty(), "forgotten in the lease's step");
    assert!(
        b.lease_back(&v(true, false, true), 1, 3_000, &yes)
            .is_empty(),
        "nothing when the rules are back"
    );
    assert_eq!(b.counters().lease_opens, 0);
    assert!(b.is_idle(), "nothing wanted");

    // `admit` no, for any cause, while the lease is out, the rules letting the two talk
    // or not: forgotten; the lease back later opens nothing.
    for talk in [true, false] {
        let mut b = b_marked(&gb);
        assert!(
            b.lease_back(&v(false, true, talk), 1, 1_000, &yes)
                .is_empty()
        );
        assert!(b.marks().is_empty(), "admit no (rules {talk}): forgotten");
        assert!(
            b.lease_back(&v(true, false, true), 1, 2_000, &yes)
                .is_empty()
        );
        assert_eq!(b.counters().lease_opens, 0);
    }
}

/// Relay draft 14, §3's second case made exact (EN36 at one member): the open on a
/// session after a gap is sent whatever wait is running, and does not end it. Here the
/// wait is draft 13's (a set closed 1 s after its grant: 10 s, then 20): the gap's open
/// goes at once; unanswered, the wait still runs to its end; its set closed within 10 s
/// is the next close, and the wait after it is double (40 s). With no gap the need sends
/// nothing until the wait ends; a gap while no wait runs opens too, of course.
#[test]
fn en36_the_open_after_a_gap_goes_whatever_wait_and_ends_none() {
    let mut a = Asker::new();
    assert!(a.need(0));
    let set = a.grant(0, true);
    a.close(1_000, set);
    let first = a.first_open(1_000);
    assert_eq!(first, 11_000, "10 s");
    let set = a.grant(11_000, true);
    a.close(12_000, set);
    assert_eq!(a.m.waiting(&H, &B), Some((32_000, 20_000)), "20 s to 32 s");
    assert!(!a.need(15_000));

    // The gap at 17 s: its open goes at once.
    let out = a.m.hub_session(&H, false, 17_000, &Lets(true));
    a.req = Some(req_of(&out));
    assert_eq!(
        a.m.waiting(&H, &B),
        Some((32_000, 20_000)),
        "the open did not end the wait"
    );
    // Unanswered: resent at 18, 20 and 24 s, given up at 28 s; the wait still runs to
    // 32 s.
    let none = |_: &PeerId, _: &PeerId| None;
    let ok = |_: &PeerId| true;
    let mut resent = 0;
    for s in 18..=29 {
        resent += a.m.tick(s * 1_000, &Lets(true), &none, &ok).len();
        assert!(!a.need(s * 1_000), "held at {s} s");
    }
    assert_eq!(resent, 3);
    assert_eq!(a.m.waiting(&H, &B), Some((32_000, 20_000)), "still waiting");
    // A second gap at 30 s, inside the wait: its open goes; its set, granted and closed
    // 1 s later, is the next close, so the wait after it is 40 s, not 10.
    let out = a.m.hub_session(&H, false, 30_000, &Lets(true));
    a.req = Some(req_of(&out));
    let set = a.grant(30_000, true);
    a.close(31_000, set);
    assert_eq!(a.m.waiting(&H, &B), Some((71_000, 40_000)), "doubled");
    assert_eq!(a.first_open(31_000), 71_000);
}

/// Relay draft 18, EN37 at one member (§3 "behind the door", §7): a notice against the
/// member itself (`Member::set_behind`). It holds a set at H for A (granted while its
/// lease was out, so marked) and one at a second hub, and wants C at H with an open in
/// flight. Behind the door it erases every set, its ids and names, its wants and its
/// marks, and returns nothing to send: no `RELAY_CLOSE`. While it lasts it opens nothing
/// (a need, a new session with a hub, the timers, the lease's step), and every frame that
/// reaches it, a grant (that it would keep, or close), a close or a size, is dropped,
/// counted, and answered with nothing; a grant is not closed. When the notice ends it
/// holds no set and opens at its next need like any peer.
#[test]
fn en37_behind_the_door_a_member_erases_every_set_and_answers_nothing() {
    let p = RustCrypto;
    let w = World::three();
    let (_, _, gb) = hub_with_set(&w, 1);
    let (set_no, ids) = ids_of(&gb);
    let h2 = [0x51; 16];
    let yes = |_: &PeerId| true;
    let none = |_: &PeerId, _: &PeerId| None;

    let mut b = b_marked(&gb);
    let (c, out) = b.frame(&p, &h2, true, &gb, 0, &Lets(true));
    assert!(matches!(c, Change::Stored { .. }) && out.is_empty());
    assert_eq!(b.want(&H, &C, 1, 0).len(), 1, "an open for C at H");
    assert_eq!((b.pairs(), b.marks()), (vec![(h2, A)], &[(H, A)][..]));
    let (in_name, out_name) = {
        let (_, _, n) = b.inbound(&h2, &ids[0].1).expect("the receive id");
        let (_, s) = b.outbound(&p, &h2, &A, 0).expect("the send id");
        (n, s)
    };
    let before = b.counters();

    b.set_behind(true);
    assert!(b.behind());
    assert!(b.pairs().is_empty(), "every set erased");
    assert!(b.held(&h2, &A).is_none());
    assert!(b.inbound(&h2, &ids[0].1).is_none(), "its receive ids");
    assert!(
        b.route(&in_name).is_none() && b.route(&out_name).is_none(),
        "its names"
    );
    assert!(b.marks().is_empty(), "its marks");
    assert!(b.is_idle(), "its wants");

    // Nothing opens while it lasts.
    assert!(b.want(&H, &A, 1, 1_000).is_empty(), "no open at a need");
    assert!(
        b.hub_session(&H, false, 1_000, &Lets(true)).is_empty(),
        "nor at a new session"
    );
    assert!(
        b.tick(5_000, &Lets(true), &none, &yes).is_empty(),
        "nor by its timers"
    );
    assert!(b.lease_back(&Lets(true), 1, 5_000, &yes).is_empty());
    assert!(b.lanes_agreed(&A, 4, 5_000, &Lets(true)).is_empty());

    // Every frame dropped, counted, answered with nothing; a grant not closed, not kept.
    let frames = [
        (regrant(&gb, 0x90, 0), "a grant it would keep"),
        (sized(&gb, 100), "a grant it would close (size)"),
        (Frame::Close { peer: A, set_no }, "a close"),
        (
            Frame::Size {
                peer: A,
                size: 1_200,
                set_no,
            },
            "a size",
        ),
    ];
    for (f, what) in &frames {
        assert_eq!(
            b.frame(&p, &H, true, f, 6_000, &Lets(true)),
            (Change::None, Vec::new()),
            "{what}: answered with nothing"
        );
    }
    assert_eq!(
        b.frame(&p, &H, true, &regrant(&gb, 0x91, 0), 6_000, &NotAdmitted),
        (Change::None, Vec::new()),
        "a grant for a peer it does not admit: not closed"
    );
    assert!(b.pairs().is_empty(), "no grant kept");
    let after = b.counters();
    assert_eq!(after.behind_dropped, before.behind_dropped + 5);
    assert_eq!(
        (after.grant_closed, after.opens, after.stale),
        (before.grant_closed, before.opens, before.stale),
        "nothing closed, opened or judged"
    );

    // The notice ends: no set, and the next need opens.
    b.set_behind(false);
    assert!(!b.behind() && b.pairs().is_empty());
    assert_eq!(
        b.want(&H, &A, 1, 7_000).len(),
        1,
        "an open at its next need"
    );
}

/// The opens among `out`.
fn opens_in(out: &[(PeerId, Frame)]) -> usize {
    out.iter()
        .filter(|(_, f)| matches!(f, Frame::Open { .. }))
        .count()
}

/// Relay draft 22 (§3, the list of opens), the member's own guards: for a peer for which
/// `view` says its own `admit` on a relayed path is not yes, nothing opens by any case,
/// even with its want still held (a caller whose state changed and that has not yet run
/// its recheck, [`Member::forget_wants`]). An open in flight is not resent by the timers,
/// a session with the hub after a gap opens nothing for it, and a session that agrees
/// more lanes than its set has opens nothing. With the view saying yes, each would.
#[test]
fn draft22_no_open_by_any_case_for_a_peer_the_view_refuses() {
    let none = |_: &PeerId, _: &PeerId| None;
    let yes = |_: &PeerId| true;
    // An open in flight: no resend while the view says no; a gap opens nothing.
    let mut m = Member::new();
    assert_eq!(opens_in(&m.want(&H, &B, 1, 0)), 1);
    for t in (1_000..=12_000).step_by(1_000) {
        assert!(
            m.tick(t, &Lets(false), &none, &yes).is_empty(),
            "no resend at {t}"
        );
    }
    assert!(
        m.hub_session(&H, false, 13_000, &Lets(false)).is_empty(),
        "no open after a gap"
    );
    // The same with the view saying yes: the gap's open goes.
    assert_eq!(opens_in(&m.hub_session(&H, false, 14_000, &Lets(true))), 1);
    // A set of one lane, and a session that agrees four: nothing while the view says no.
    let p = RustCrypto;
    let w = World::three();
    let (_, ga, _) = hub_with_set(&w, 1);
    let mut m = Member::new();
    m.want(&H, &B, 1, 0);
    let (c, _) = m.frame(&p, &H, true, &ga, 0, &Lets(true));
    assert!(matches!(c, Change::Stored { .. }), "{c:?}");
    assert!(m.lanes_agreed(&B, 4, 1_000, &Lets(false)).is_empty());
    assert_eq!(opens_in(&m.lanes_agreed(&B, 4, 1_000, &Lets(true))), 1);
}

/// Relay draft 22:
/// [`Member::forget_wants`] erases the want of a peer the view refuses, with its request in
/// flight and its resends, at every hub; it keeps a wait of §3 for the pair, and its
/// doubling.
/// - An open in flight, forgotten: no resend once the view says yes again, no open after
///   a gap, and the next need, 2 s after the open, opens at once (no wait: no refusal
///   and no close came).
/// - Refused with code 3: the wait runs on through the forgetting; a need before its end
///   opens nothing, one at its end opens, and refused again the wait is doubled.
/// - Its resends given up, then the lease's step with no mark: [`Member::lease_back`]
///   opens nothing for the old want; only a mark opens there.
#[test]
fn draft22_forget_wants_erases_the_request_and_keeps_the_wait() {
    let none = |_: &PeerId, _: &PeerId| None;
    let yes = |_: &PeerId| true;
    let p = RustCrypto;

    let mut m = Member::new();
    m.want(&H, &B, 1, 0);
    m.want(&C, &B, 1, 0);
    m.forget_wants(&Lets(false));
    assert!(m.is_idle(), "the wants at both hubs erased");
    assert_eq!(m.waiting(&H, &B), None, "and no wait: none was running");
    for t in [1_000, 1_500] {
        assert!(
            m.tick(t, &Lets(true), &none, &yes).is_empty(),
            "no resend at {t}"
        );
    }
    assert!(m.hub_session(&H, false, 1_600, &Lets(true)).is_empty());
    assert_eq!(
        opens_in(&m.want(&H, &B, 1, 2_000)),
        1,
        "the next need opens at once"
    );

    // A wait of §3 is the pair's: kept, and so is its doubling.
    let mut m = Member::new();
    let req = req_of(&m.want(&H, &B, 1, 0));
    m.frame(
        &p,
        &H,
        true,
        &Frame::Refuse {
            req,
            code: Code::NoSession,
        },
        100,
        &Lets(true),
    );
    assert_eq!(m.waiting(&H, &B), Some((10_100, 10_000)));
    m.forget_wants(&Lets(false));
    assert_eq!(
        m.waiting(&H, &B),
        Some((10_100, 10_000)),
        "the wait kept through the forgetting"
    );
    assert!(m.want(&H, &B, 1, 3_000).is_empty(), "held by the wait");
    assert!(m.want(&H, &B, 1, 10_000).is_empty(), "held by the wait");
    let req = req_of(&m.want(&H, &B, 1, 10_100));
    m.frame(
        &p,
        &H,
        true,
        &Frame::Refuse {
            req,
            code: Code::NoSession,
        },
        10_200,
        &Lets(true),
    );
    assert_eq!(
        m.waiting(&H, &B),
        Some((30_200, 20_000)),
        "the doubling kept"
    );

    // A want given up, and the lease's step with no mark.
    let mut m = Member::new();
    m.want(&H, &B, 1, 0);
    let resends: usize = (1..=12)
        .map(|s| m.tick(s * 1_000, &Lets(true), &none, &yes).len())
        .sum();
    assert_eq!(resends, 3, "resent after 1, 2 and 4 s, then given up");
    assert!(
        m.lease_back(&Lets(true), 1, 13_000, &yes).is_empty(),
        "no open for a want with no mark"
    );
}
