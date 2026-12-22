//! Targets 12 to 16: the state machines. Their inputs are scripts; where a MAC or an
//! AEAD stands in the way, the harness puts a right one on (see `world`).

use std::collections::{BTreeSet, HashMap, VecDeque};

use k5p::control::ControlReassembly;
use k5p::endpoint::{ControlOut, Endpoint, IpOut, Output, To};
use k5p::exchange::KeyStore;
use k5p::fragments::{
    ENTRIES_PER_PREFIX, ENTRIES_PER_SOURCE, ENTRIES_TOTAL, EntryKey, Reassembly, SEEN_PER_PREFIX,
    SEEN_PER_SOURCE, SEEN_TOTAL, SeenSet,
};
use k5p::gate::RealGate;
use k5p::keys::{SessionSecrets, lane_secret};
use k5p::lane::{FORWARD_BUDGET, RecvLane, SendLane};
use k5p::session::{Kind, Role, Session, SessionParams, Slot, What};
use k5p::wire::{
    CONTROL_MARKER, Class, FragmentOf, INIT_LEN, Suite, Transport, build_cookie_request,
    build_fragment, is_control_frame,
};
use k5p_crypto::{AeadAlg, Provider, Zeroizing};

use crate::mutate::Shape;
use crate::reach::{Reached, hit};
use crate::world::{
    Counting, P, cookie_of, endpoint, fix_fmac, fix_mac1, fix_mac2, member, next_record, record,
    source, who,
};
use crate::{Target, alloc};

// ---------------------------------------------------------------- 12: the responder

const FIX_MAC1: u8 = 0x01;
const FIX_MAC2: u8 = 0x02;
const SOURCE: u8 = 0x0C;
const STEP: u8 = 0x10;
const MINUTE: u8 = 0x20;
const FIX_FMAC: u8 = 0x40;

/// A responder with the real gate, and one member it knows. The script is a run of
/// datagrams, each with flags: fix its mac1, fix its mac2, fix its fmac, which source,
/// and how much time passes first.
fn responder(d: &[u8]) {
    let (wa, wb) = (who(true), who(false));
    let mut entropy = Counting::new(0xB0);
    let mut b = endpoint(&wb, false, RealGate::new(), &mut entropy);
    b.set_member(member(&wa), KeyStore::default());
    let s_b = P.dh_public(&wb.secret);
    let peers = b.peers();
    let mut now = 0u64;
    let mut rest = d;
    while let Some((flags, bytes)) = next_record(&mut rest, 1500) {
        let mut pkt = bytes.to_vec();
        let src = source((flags & SOURCE) >> 2);
        if flags & STEP != 0 {
            now += 250;
        }
        if flags & MINUTE != 0 {
            now += 60_000;
            let _ = b.tick(&P, now, &mut entropy);
        }
        if flags & FIX_MAC1 != 0 {
            fix_mac1(&mut pkt, &s_b);
        }
        if flags & FIX_MAC2 != 0 {
            fix_mac2(&mut pkt, &src);
        }
        if flags & FIX_FMAC != 0 {
            fix_fmac(&mut pkt, &src);
        }
        let had_session = b.indexes() > 0;
        let before = alloc::taken();
        let out = b.datagram_in(&P, &pkt, src, now, &mut entropy);
        let asked = alloc::taken() - before;
        // With no session before or after: never more than one datagram back, to the
        // source, and never a longer one than the one it answers (§4.6: no
        // amplification). (A CONF that creates a session is answered by an ACK and may
        // have a pair-key frame right behind it; that is a peer, not a stranger.)
        let stranger = !had_session && b.indexes() == 0;
        if stranger {
            // One datagram back; or, for the fragment that completes an INIT, the RESP
            // in as many fragments as the INIT came in (§4.8), at most four.
            let most = if pkt.first() == Some(&0x05) { 4 } else { 1 };
            assert!(
                out.send.len() <= most,
                "{} replies to one datagram",
                out.send.len()
            );
            for reply in &out.send {
                assert_eq!(reply.to, To::Source(src));
                assert!(
                    reply.bytes.len() <= pkt.len(),
                    "a reply longer than what it answers"
                );
            }
        }
        // Nothing is handed up without a session.
        if !had_session && b.indexes() == 0 {
            assert!(
                out.ip.is_empty()
                    && out.control.is_empty()
                    && out.probes.is_empty()
                    && out.heard.is_empty()
            );
        }
        // Anything that is not answered with a RESP made the responder keep nothing
        // and ask for little: a stranger costs no memory.
        let resp = out.send.iter().any(|r| r.bytes.first() == Some(&0x02));
        if resp {
            hit(Reached::Resp);
        }
        if out.send.iter().any(|r| r.bytes.first() == Some(&0x03)) {
            hit(Reached::CookieReply);
        }
        if !had_session && b.indexes() > 0 {
            hit(Reached::ResponderSession);
        }
        if pkt.first() == Some(&0x05) && out.send.iter().any(|r| r.bytes.first() == Some(&0x05)) {
            hit(Reached::FragmentedInit);
        }
        if !resp && !had_session && b.indexes() == 0 {
            assert!(
                asked <= 64 * 1024,
                "{asked} bytes asked for by a datagram that got no RESP"
            );
        }
        assert_eq!(b.peers(), peers, "the roster is the only source of peers");
        assert!(b.indexes() <= 8, "sessions pile up");
    }
}

fn responder_seeds() -> Vec<Vec<u8>> {
    let (wa, wb) = (who(true), who(false));
    let (mut ea, mut eb) = (Counting::new(0xA0), Counting::new(0xB0));
    let mut a = endpoint(&wa, false, RealGate::new(), &mut ea);
    let mut b = endpoint(&wb, false, RealGate::new(), &mut eb);
    a.set_member(member(&wb), KeyStore::default());
    b.set_member(member(&wa), KeyStore::default());
    // A genuine first contact, recorded: the run's responder has the same entropy, so
    // the same INIT gets the same RESP and the recorded CONF is good for it.
    let mut out = Output::default();
    a.connect(&P, &wb.peer_id, 0, &mut ea, &mut out)
        .expect("A starts");
    let init = out.send[0].bytes.clone();
    let resp = b.datagram_in(&P, &init, source(0), 0, &mut eb);
    let conf = a.datagram_in(&P, &resp.send[0].bytes, source(1), 0, &mut ea);
    let conf_bytes = conf.send[0].bytes.clone();
    let ack = b.datagram_in(&P, &conf_bytes, source(0), 0, &mut eb);
    let mut whole = record(0, &init);
    whole.extend(record(0, &conf_bytes));
    for d in a
        .datagram_in(&P, &ack.send[0].bytes, source(1), 0, &mut ea)
        .send
    {
        whole.extend(record(0, &d.bytes));
    }
    let mut seeds = vec![whole, record(0, &init), record(FIX_MAC1 | FIX_MAC2, &init)];
    // The INIT again from another source, and after time has passed.
    let mut twice = record(0, &init);
    twice.extend(record(0x04 | STEP, &init));
    twice.extend(record(MINUTE, &init));
    seeds.push(twice);
    // A cookie request, with and without a right mac1.
    let request = build_cookie_request(0x0102_0304);
    seeds.push(record(FIX_MAC1, &request));
    seeds.push(record(0, &request));
    // The INIT with a mac2, cut in two and in four, each piece with a right fmac.
    let mut with_mac2 = init.clone();
    fix_mac2(&mut with_mac2, &source(0));
    for total in [2u8, 4] {
        let mut script = Vec::new();
        for index in 0..total {
            let f = build_fragment(FragmentOf::Init, total, index, 7, 1, &with_mac2)
                .expect("a fragment");
            script.extend(record(FIX_FMAC, &f));
        }
        seeds.push(script);
    }
    // INITs from the vectors: other keys, so strangers here, with right MACs put on.
    for v in crate::corpus::pick(
        INIT_LEN,
        |b| b.len() == INIT_LEN && b[0] == 0x01,
        vec![0x01; INIT_LEN],
    )
    .into_iter()
    .take(4)
    {
        seeds.push(record(FIX_MAC1 | FIX_MAC2, &v));
    }
    seeds
}

// ------------------------------------------------- 13: the reassembler and the seen-set

/// The reassembly table as K5P 4.8 steps 4 to 6 word it, written here from the spec and
/// not from `fragments.rs`: what the real table must do, fragment by fragment.
#[derive(Default)]
struct ModelTable {
    /// Oldest first.
    entries: Vec<ModelEntry>,
}

struct ModelEntry {
    key: EntryKey,
    total: u8,
    first_ms: u64,
    parts: [Option<Vec<u8>>; 4],
}

impl ModelTable {
    fn erase_oldest(&mut self, of: impl Fn(&ModelEntry) -> bool) {
        if let Some(at) = self.entries.iter().position(of) {
            self.entries.remove(at);
        }
    }

    fn add(
        &mut self,
        key: EntryKey,
        total: u8,
        index: u8,
        data: &[u8],
        now: u64,
    ) -> Option<Vec<u8>> {
        // "`total` is 2, 3 or 4; `index` is 0..`total - 1`."
        if !(2..=4).contains(&total) || index >= total {
            return None;
        }
        // "An entry lives 1 second from its first fragment, then is erased."
        self.entries.retain(|e| now - e.first_ms < 1000);
        // Step 4. An IPv4 source is its /32, its prefix the /24.
        if !self.entries.iter().any(|e| e.key == key) {
            let (source, prefix) = (key.addr, &key.addr[..15]);
            if self.entries.iter().filter(|e| e.key.addr == source).count() >= 4 {
                self.erase_oldest(|e| e.key.addr == source);
            }
            if self
                .entries
                .iter()
                .filter(|e| &e.key.addr[..15] == prefix)
                .count()
                >= 16
            {
                self.erase_oldest(|e| &e.key.addr[..15] == prefix);
            }
            if self.entries.len() >= 4096 {
                self.erase_oldest(|_| true);
            }
            self.entries.push(ModelEntry {
                key,
                total,
                first_ms: now,
                parts: [None, None, None, None],
            });
        }
        let at = self.entries.iter().position(|e| e.key == key)?;
        let entry = &mut self.entries[at];
        // Step 5: "Store the fragment if that `index` is empty and `total` equals the
        // entry's; otherwise ignore it."
        if entry.total != total {
            return None;
        }
        let slot = &mut entry.parts[usize::from(index)];
        if slot.is_none() {
            *slot = Some(data.to_vec());
        }
        // Step 6: "When every index is present: erase the entry, join the slices".
        let n = usize::from(total);
        if entry.parts[..n].iter().any(Option::is_none) {
            return None;
        }
        let entry = self.entries.remove(at);
        Some(
            entry
                .parts
                .into_iter()
                .take(n)
                .flatten()
                .flatten()
                .collect(),
        )
    }
}

/// Fragments into a reassembly, and digests into a seen-set, from eight addresses in two
/// prefixes. Each record: address, port, frag_id, msg_id, total, index, a length, a time
/// step; then that many bytes of data.
fn reassembler(d: &[u8]) {
    let mut r = Reassembly::new();
    let mut model = ModelTable::default();
    let mut seen = SeenSet::new();
    // What was ever given for a key and an index, to check what comes out joined.
    let mut given: HashMap<(EntryKey, u8), Vec<Vec<u8>>> = HashMap::new();
    let (mut sources, mut prefixes) = (BTreeSet::new(), BTreeSet::new());
    let mut now = 0u64;
    let mut rest = d;
    while rest.len() >= 8 {
        let (h, tail) = rest.split_at(8);
        let len = (usize::from(h[6]) * 3).min(tail.len());
        let (data, tail) = tail.split_at(len);
        rest = tail;
        let mut addr = [0u8; 16];
        addr[10..12].copy_from_slice(&[0xff, 0xff]);
        addr[12..].copy_from_slice(&[198, 18, h[0] & 1, 1 + ((h[0] >> 1) & 3)]);
        now += u64::from(h[7] & 0x0f) * 100;
        let key = EntryKey {
            addr,
            port: 4000 + u16::from(h[1] & 1),
            frag_id: u32::from(h[2] & 3),
            msg_id: u32::from(h[3] & 1),
        };
        let (total, index) = (h[4] % 6, h[5] % 6);
        sources.insert(addr);
        prefixes.insert(addr[14]);
        given.entry((key, index)).or_default().push(data.to_vec());
        let joined = r.add(key, total, index, data, now);
        // The spec's rule, exactly: the first piece stored for an index wins, and the
        // message completes when the model's does, with the model's bytes.
        assert_eq!(
            joined,
            model.add(key, total, index, data, now),
            "the reassembly and the spec's rule disagree"
        );
        assert_eq!(r.len(), model.entries.len(), "the tables differ in size");
        if let Some(joined) = joined {
            hit(Reached::Joined);
            assert!((2..=4).contains(&total) && index < total);
            // What comes out is, piece by piece, something that was put in for that
            // key at that index: the safety property, held apart from the model above.
            // Every choice of given pieces is followed, as the set of offsets it can end
            // at (matching the longest piece first was wrong: the first one stored wins).
            let joined = &joined;
            let mut ends = BTreeSet::from([0usize]);
            for i in 0..total {
                let all = given.get(&(key, i)).map_or(&[][..], Vec::as_slice);
                ends = ends
                    .iter()
                    .flat_map(|&at| {
                        all.iter()
                            .filter(move |p| joined[at..].starts_with(p))
                            .map(move |p| at + p.len())
                    })
                    .collect();
                assert!(
                    !ends.is_empty(),
                    "piece {i} of a joined message was never given"
                );
            }
            assert!(
                ends.contains(&joined.len()),
                "a joined message is not made of pieces that were given"
            );
        }
        assert!(r.len() <= ENTRIES_TOTAL);
        assert!(
            r.len() <= ENTRIES_PER_SOURCE * sources.len(),
            "more than 4 entries a source"
        );
        assert!(
            r.len() <= ENTRIES_PER_PREFIX * prefixes.len(),
            "more than 16 entries a prefix"
        );
        // The seen-set: a digest made of the record's head.
        let mut digest = [h[2]; 16];
        digest[..8].copy_from_slice(h);
        let was_new = seen.insert(digest, &addr, now);
        if !was_new {
            hit(Reached::SeenAgain);
        }
        if was_new {
            assert!(
                !seen.insert(digest, &addr, now),
                "a digest just remembered is new again"
            );
        }
        assert!(seen.len() <= SEEN_TOTAL);
        assert!(seen.count_for_source(&addr) <= SEEN_PER_SOURCE);
        assert!(seen.count_for_prefix(&addr) <= SEEN_PER_PREFIX);
    }
}

fn reassembler_seeds() -> Vec<Vec<u8>> {
    let piece = |addr: u8, frag: u8, total: u8, index: u8, step: u8, data: &[u8]| {
        let mut v = vec![addr, 0, frag, 0, total, index, (data.len() / 3) as u8, step];
        v.extend_from_slice(&data[..data.len() / 3 * 3]);
        v
    };
    let mut two = piece(0, 1, 2, 0, 0, &[0x11; 30]);
    two.extend(piece(0, 1, 2, 1, 1, &[0x22; 30]));
    // The same fragment again: its digest is already in the seen-set.
    two.extend(piece(0, 1, 2, 1, 1, &[0x22; 30]));
    let mut four_out_of_order = Vec::new();
    for index in [3u8, 1, 0, 2] {
        four_out_of_order.extend(piece(2, 2, 4, index, 0, &[index; 12]));
    }
    // Five messages from one source (the oldest must go), then one that expires.
    let mut crowd = Vec::new();
    for frag in 0..4u8 {
        crowd.extend(piece(4, frag, 2, 0, 0, &[frag; 9]));
    }
    crowd.extend(piece(4, 0, 3, 0, 15, &[9; 9]));
    crowd.extend(piece(4, 0, 3, 1, 0, &[8; 9]));
    vec![two, four_out_of_order, crowd]
}

// ---------------------------------------------------------------------- 14: the lane

/// One lane, a sender and a receiver, and a script of sends, phase changes, deliveries,
/// replays, changed copies, forgeries and time. The properties are the lane checker's.
fn lane(d: &[u8]) {
    let secret = || Zeroizing::new([0x51u8; 32]);
    let mut tx = SendLane::new(&P, AeadAlg::ChaCha20Poly1305, 1, secret(), 0).expect("a lane");
    let mut rx = RecvLane::new(&P, AeadAlg::ChaCha20Poly1305, secret(), 0).expect("a lane");
    let mut sent: Vec<Vec<u8>> = Vec::new();
    let mut accepted = vec![false; 0];
    let mut now = 0u64;
    let mut highest: Option<u64> = None;
    let mut it = d.iter().copied();
    let deliver = |rx: &mut RecvLane,
                   packet: &[u8],
                   genuine: Option<usize>,
                   accepted: &mut Vec<bool>,
                   tx_phase: u16,
                   now: u64,
                   highest: &mut Option<u64>| {
        let Ok(t) = Transport::parse(packet) else {
            return;
        };
        let (attempts, failures) = (rx.aead_attempts(), rx.tag_failures());
        let phase_before = rx.phase();
        let result = rx.open(&P, &t.header, t.aad, t.sealed, now);
        if rx.phase() != phase_before {
            hit(Reached::LanePhase);
        }
        if rx.tag_failures() > failures {
            hit(Reached::LaneForgery);
        }
        assert!(
            rx.aead_attempts() - attempts <= 1,
            "more than one AEAD attempt for one packet"
        );
        assert!(rx.tag_failures() - failures <= rx.aead_attempts() - attempts);
        assert!(rx.forward_tokens(now) <= FORWARD_BUDGET);
        assert!(
            u16::from(rx.phase()) <= tx_phase,
            "the receiver passed the sender"
        );
        assert!(rx.highest() >= *highest, "hi went back");
        *highest = rx.highest();
        if let Ok(plain) = result {
            hit(Reached::LaneAccepted);
            let i = genuine.expect("a packet the sender did not make was accepted");
            assert!(!accepted[i], "a packet was accepted twice");
            accepted[i] = true;
            assert_eq!(
                &plain[..],
                &[i as u8; 16][..],
                "the wrong plaintext came out"
            );
        }
    };
    while let Some(op) = it.next() {
        match op % 8 {
            0 if sent.len() < 250 => {
                if let Ok(p) = tx.seal(
                    &P,
                    Class::Ip,
                    false,
                    0x0a0b_0c0d,
                    &[sent.len() as u8; 16],
                    0,
                ) {
                    sent.push(p);
                    accepted.push(false);
                }
            }
            1 if tx.phase() < 200 => {
                let _ = tx.advance(&P);
            }
            2 | 7 if !sent.is_empty() => {
                let i = if op % 8 == 7 {
                    sent.len() - 1
                } else {
                    usize::from(it.next().unwrap_or(0)) % sent.len()
                };
                let packet = sent[i].clone();
                deliver(
                    &mut rx,
                    &packet,
                    Some(i),
                    &mut accepted,
                    tx.phase(),
                    now,
                    &mut highest,
                );
            }
            // A copy of a genuine packet with one byte changed: a forgery, unless
            // nothing changed.
            3 if !sent.is_empty() => {
                let i = usize::from(it.next().unwrap_or(0)) % sent.len();
                let mut packet = sent[i].clone();
                let at = usize::from(it.next().unwrap_or(0)) % packet.len();
                let x = it.next().unwrap_or(1);
                packet[at] ^= x;
                let genuine = (x == 0).then_some(i);
                deliver(
                    &mut rx,
                    &packet,
                    genuine,
                    &mut accepted,
                    tx.phase(),
                    now,
                    &mut highest,
                );
            }
            // A packet no key sealed, with any phase byte and any counter.
            4 => {
                let phase = it.next().unwrap_or(0);
                let counter =
                    u64::from(it.next().unwrap_or(0)) | u64::from(it.next().unwrap_or(0)) << 8;
                let mut packet = vec![0x06, 0x00, 0x01, phase, 0x0d, 0x0c, 0x0b, 0x0a];
                packet.extend_from_slice(&counter.to_le_bytes());
                packet.extend_from_slice(&[0xF0; 32]);
                deliver(
                    &mut rx,
                    &packet,
                    None,
                    &mut accepted,
                    tx.phase(),
                    now,
                    &mut highest,
                );
            }
            5 => now += u64::from(it.next().unwrap_or(1)) * 100,
            6 => rx.expire_previous(now),
            _ => {}
        }
    }
}

// ------------------------------------------- 15: what a session takes from its own peer

/// A session's receive path, fed packets that DO authenticate: the script chooses the
/// session's kind, whether its peer is a hub and how many lanes it has, then for each
/// packet a class, the probe bit, a lane and a plaintext, which the harness seals with
/// the session's own keys. This is the code a compromised or faulty peer reaches.
fn session_receive(d: &[u8]) {
    let Some((&conf, mut rest)) = d.split_first() else {
        return;
    };
    let kind = [
        Kind::Normal,
        Kind::Restricted,
        Kind::ControlOnly,
        Kind::Join,
    ][usize::from(conf & 3)];
    let hub = conf & 4 != 0;
    let lanes = 1 + ((conf >> 3) & 3);
    let secrets = || SessionSecrets {
        c_i2r: Zeroizing::new([0x51; 32]),
        c_r2i: Zeroizing::new([0x52; 32]),
        exporter: Zeroizing::new([0x53; 32]),
    };
    let params = SessionParams::new(
        Suite::ChaChaPoly,
        Role::Responder,
        kind,
        0xB0B0_B0B0,
        0xA0A0_A0A0,
        secrets(),
        0,
    )
    .with_lanes(lanes)
    .with_hub(hub);
    let mut session = Session::new(&P, params).expect("a session");
    let carries_data = session.carries_data();
    let c_i2r = secrets().c_i2r;
    let mut tx: Vec<SendLane> = (0..lanes)
        .map(|l| {
            let ls = lane_secret(&P, &c_i2r, l).expect("a lane secret");
            // Counter 0 of the initiator's lane 0 was CONF.
            SendLane::new(&P, AeadAlg::ChaCha20Poly1305, l, ls, u64::from(l == 0)).expect("a lane")
        })
        .collect();
    let mut reassembly = ControlReassembly::new();
    let mut now = 0u64;
    while let Some((flags, bytes)) = next_record(&mut rest, 4096) {
        let class = [
            Class::Ip,
            Class::Stream,
            Class::LatencyCritical,
            Class::Reserved,
        ][usize::from(flags & 3)];
        let probe = flags & 4 != 0;
        let l = usize::from((flags >> 3) & 3) % tx.len();
        now += u64::from(flags >> 6) * 1_000;
        let mut plain = if flags & 0x20 != 0 {
            CONTROL_MARKER.to_vec()
        } else {
            Vec::new()
        };
        plain.extend_from_slice(bytes);
        plain.resize(plain.len().div_ceil(16) * 16, 0);
        let Ok(packet) = tx[l].seal(&P, class, probe, 0xB0B0_B0B0, &plain, 0) else {
            continue;
        };
        let Ok(got) = session.open(&P, &packet, now) else {
            hit(Reached::SessionRefused);
            continue;
        };
        match got.what {
            What::Control => hit(Reached::SessionControl),
            What::Ip => hit(Reached::SessionIp),
            _ => {}
        }
        assert_eq!(
            &got.plaintext[..],
            &plain[..],
            "what was sealed is what comes out"
        );
        assert_eq!((got.lane, got.class), (l as u8, class));
        // §6: v1 drops class 1 and class 3.
        assert!(matches!(class, Class::Ip | Class::LatencyCritical));
        // §6: a session without data takes only class 0 on lane 0 that is empty, a
        // control frame or a probe.
        if !carries_data {
            assert!(
                l == 0 && class == Class::Ip && got.what != What::Ip,
                "a session without data delivered {:?}",
                got.what
            );
        }
        // §6: on a session with a hub, no IP.
        if hub {
            assert!(
                class == Class::Ip && got.what != What::Ip,
                "a hub session delivered IP"
            );
        }
        match got.what {
            What::Empty => assert!(plain.is_empty() && !probe),
            What::Probe => assert!(probe),
            What::Control => {
                assert!(!probe && class == Class::Ip && l == 0 && is_control_frame(&plain));
                let _ = reassembly.add(&plain, now);
                assert!(reassembly.unfinished().len() <= k5p::control::MAX_UNFINISHED);
            }
            What::Ip => assert!(!probe && !plain.is_empty()),
        }
    }
}

fn session_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for conf in [0u8, 1, 2, 3, 4, 0x08, 0x1C] {
        let mut s = vec![conf];
        s.extend(record(0, &[0x45; 32]));
        s.extend(record(0, &[]));
        s.extend(record(4, &[0x99; 16]));
        s.extend(record(
            0x20,
            &[0x13, 0, 0, 0, 0, 0, 1, 0, 0, 4, b'b', b'e', b'a', b't'],
        ));
        s.extend(record(0x20, &[0x12, 0, 7, 0, 0, 0, 3, 0, 0, 2, b'h', b'i']));
        s.extend(record(0x0A, &[0x45; 48]));
        s.extend(record(1, &[0x45; 16]));
        s.extend(record(0x42, &[0x60; 32]));
        seeds.push(s);
    }
    seeds
}

// ----------------------------------------------- 16: two endpoints under any schedule

struct Side {
    e: Endpoint<RealGate>,
    entropy: Counting,
    peer: [u8; 16],
    /// Datagrams it has yet to send.
    out: VecDeque<Vec<u8>>,
    /// What it sent as IP and as control bodies, by number.
    sent_ip: BTreeSet<u32>,
    sent_control: BTreeSet<u32>,
    /// What it was handed, by number: each at most once.
    got_ip: BTreeSet<u32>,
    got_control: BTreeSet<u32>,
}

fn number(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?))
}

/// Takes what an endpoint put out: queues its datagrams, and checks everything it was
/// handed against what the OTHER side sent.
fn take(side: &mut Side, other_ip: &BTreeSet<u32>, other_control: &BTreeSet<u32>, out: Output) {
    side.out.extend(out.send.into_iter().map(|d| d.bytes));
    for ip in &out.ip {
        let n = number(&ip.packet).expect("a delivered packet is one of ours");
        assert!(
            other_ip.contains(&n),
            "IP was delivered that the peer never sent"
        );
        assert!(side.got_ip.insert(n), "an IP packet was delivered twice");
        hit(Reached::PairIp);
        // Only a normal session delivers IP: it is the current one or one of the previous
        // ones (K5P draft 43: up to four are kept, each by its own KEEP_PREVIOUS).
        let normal = [
            Slot::Current,
            Slot::Previous,
            Slot::Earlier(1),
            Slot::Earlier(2),
            Slot::Earlier(3),
        ]
        .into_iter()
        .any(|slot| {
            side.e
                .session(&ip.peer, slot)
                .is_some_and(|(index, kind)| index == ip.session && kind == Kind::Normal)
        });
        assert!(normal, "IP came from a session that is not a normal one");
    }
    for c in &out.control {
        // Frames of the pair-key exchange and the like are the endpoint's own; ours
        // are the ones with our ctype and a number in them.
        if c.ctype == 0x13 && c.body.len() == 12 {
            let n = number(&c.body).expect("twelve bytes");
            assert!(
                other_control.contains(&n),
                "a control message was delivered that the peer never sent"
            );
            assert!(
                side.got_control.insert(n),
                "a control message was delivered twice"
            );
            hit(Reached::PairControl);
        }
    }
}

/// Two endpoints that know each other, each with the real gate, and a script: connect,
/// send, deliver, drop, duplicate, corrupt, let time pass.
fn endpoint_pair(d: &[u8]) {
    let (wa, wb) = (who(true), who(false));
    let make = |me: &crate::world::Who, other: &crate::world::Who, salt: u8| {
        let mut entropy = Counting::new(salt);
        let mut e = endpoint(me, false, RealGate::new(), &mut entropy);
        e.set_member(member(other), KeyStore::default());
        Side {
            e,
            entropy,
            peer: other.peer_id,
            out: VecDeque::new(),
            sent_ip: BTreeSet::new(),
            sent_control: BTreeSet::new(),
            got_ip: BTreeSet::new(),
            got_control: BTreeSet::new(),
        }
    };
    let mut sides = [make(&wa, &wb, 0xA0), make(&wb, &wa, 0xB0)];
    let mut now = 0u64;
    let mut next = 1u32;
    let mut it = d.iter().copied();
    while let Some(op) = it.next() {
        let who = usize::from(op & 1);
        let (me, other) = {
            let (l, r) = sides.split_at_mut(1);
            if who == 0 {
                (&mut l[0], &mut r[0])
            } else {
                (&mut r[0], &mut l[0])
            }
        };
        let mut out = Output::default();
        match (op >> 1) % 10 {
            0 => {
                let _ = me.e.connect(&P, &me.peer, now, &mut me.entropy, &mut out);
            }
            1 | 2 => {
                let mut packet = [0u8; 32];
                packet[0] = 0x45;
                packet[3] = 32;
                packet[8..12].copy_from_slice(&next.to_le_bytes());
                let ip = IpOut {
                    class: Class::Ip,
                    lane: 0,
                    packet: &packet,
                };
                if me
                    .e
                    .send_ip(&P, &me.peer, &ip, now, &mut me.entropy, &mut out)
                    .is_ok()
                {
                    me.sent_ip.insert(next);
                }
                next += 1;
            }
            3 => {
                let mut body = [0u8; 12];
                body[8..12].copy_from_slice(&next.to_le_bytes());
                let message = ControlOut {
                    ctype: 0x13,
                    body: &body,
                };
                if me
                    .e
                    .send_control(&P, &me.peer, &message, now, &mut me.entropy, &mut out)
                    .is_ok()
                {
                    me.sent_control.insert(next);
                }
                next += 1;
            }
            // Deliver the other side's next datagram to me: as it is, twice, or with a
            // byte changed; or lose it.
            4..=7 => {
                let Some(datagram) = other.out.pop_front() else {
                    continue;
                };
                let src = source(who as u8);
                match (op >> 1) % 10 {
                    4 => out = me.e.datagram_in(&P, &datagram, src, now, &mut me.entropy),
                    5 => {
                        let first = me.e.datagram_in(&P, &datagram, src, now, &mut me.entropy);
                        take(me, &other.sent_ip, &other.sent_control, first);
                        out = me.e.datagram_in(&P, &datagram, src, now, &mut me.entropy);
                    }
                    6 => {
                        let mut changed = datagram;
                        let at = usize::from(it.next().unwrap_or(0)) % changed.len().max(1);
                        if let Some(b) = changed.get_mut(at) {
                            *b ^= it.next().unwrap_or(1) | 1;
                        }
                        out = me.e.datagram_in(&P, &changed, src, now, &mut me.entropy);
                    }
                    _ => {}
                }
            }
            8 => {
                now += u64::from(it.next().unwrap_or(1)) * 500;
                out = me.e.tick(&P, now, &mut me.entropy);
                // What was due is done: nothing is left due at this instant.
                if let Some(at) = me.e.next_deadline() {
                    assert!(
                        at > now,
                        "a deadline at {at} is still due after a tick at {now}"
                    );
                }
            }
            // Deliver everything, both ways, until both are quiet.
            _ => {
                take(me, &other.sent_ip, &other.sent_control, out);
                for _ in 0..64 {
                    if sides[0].out.is_empty() && sides[1].out.is_empty() {
                        break;
                    }
                    for to in 0..2usize {
                        let (l, r) = sides.split_at_mut(1);
                        let (me, other) = if to == 0 {
                            (&mut l[0], &mut r[0])
                        } else {
                            (&mut r[0], &mut l[0])
                        };
                        if let Some(datagram) = other.out.pop_front() {
                            let o = me.e.datagram_in(
                                &P,
                                &datagram,
                                source(to as u8),
                                now,
                                &mut me.entropy,
                            );
                            take(me, &other.sent_ip, &other.sent_control, o);
                        }
                    }
                }
                for side in &sides {
                    if side.e.counters().dropped > 0 {
                        hit(Reached::PairDropped);
                    }
                    assert_eq!(side.e.peers(), 1);
                    assert!(side.e.indexes() <= 8, "sessions pile up");
                }
                continue;
            }
        }
        take(me, &other.sent_ip, &other.sent_control, out);
    }
}

fn endpoint_seeds() -> Vec<Vec<u8>> {
    // op = (kind << 1) | who. 18 = settle, 0/1 = connect, 2/3 = IP, 6/7 = control,
    // 8/9 = deliver, 16/17 = tick (with a count of half-seconds after it).
    vec![
        vec![0, 18, 2, 18, 3, 18, 6, 18, 7, 18],
        vec![0, 1, 18, 2, 3, 18, 16, 20, 17, 20, 18, 2, 18],
        vec![
            0, 18, 2, 3, 9, 8, 11, 10, 13, 0, 1, 12, 5, 3, 18, 16, 40, 18,
        ],
        vec![
            0, 18, 16, 250, 17, 250, 2, 18, 16, 250, 17, 250, 3, 18, 16, 250, 18,
        ],
        vec![2, 18, 3, 18, 16, 2, 17, 2, 18, 16, 60, 17, 60, 18, 2, 3, 18],
        // An input a gate's run found (227 bytes): IP delivered from a previous session
        // older than the newest one, which this harness's own check did not look for
        // once several previous sessions were kept (K5P draft 43). Every seed is run
        // unmutated before the timed loop, so every run replays it.
        hex_seed(include_str!(
            "../../seeds/endpoint_pair-previous-sessions.hex"
        )),
    ]
}

/// A seed kept as hex text in `fuzz/seeds/`.
fn hex_seed(text: &str) -> Vec<u8> {
    let text = text.trim();
    assert!(
        !text.is_empty() && text.len().is_multiple_of(2),
        "a seed file holds an even number of hex digits"
    );
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("a seed file is hex"))
        .collect()
}

// ------------------------------------------- 17: the initiator behind a right mac1

const FIX_RESP: u8 = 0x01;
const FIX_RFRAG: u8 = 0x02;
const AS_COOKIE: u8 = 0x04;
const TICK: u8 = 0x08;

/// What the harness knows as the responder it plays: the initiator's INIT, the RESP a
/// real responder makes for it, and the key of that RESP's mac1.
struct Played {
    a: Endpoint<RealGate>,
    entropy: Counting,
    init: Vec<u8>,
    resp: Vec<u8>,
    rmk: [u8; 32],
    s_b: [u8; 32],
}

fn played() -> Played {
    let (wa, wb) = (who(true), who(false));
    let (mut ea, mut eb) = (Counting::new(0xA0), Counting::new(0xB0));
    let mut a = endpoint(&wa, false, RealGate::new(), &mut ea);
    let mut b = endpoint(&wb, false, RealGate::new(), &mut eb);
    a.set_member(member(&wb), KeyStore::default());
    b.set_member(member(&wa), KeyStore::default());
    let mut out = Output::default();
    a.connect(&P, &wb.peer_id, 0, &mut ea, &mut out)
        .expect("A starts");
    let init = out.send[0].bytes.clone();
    let resp = b.datagram_in(&P, &init, source(0), 0, &mut eb).send[0]
        .bytes
        .clone();
    let parsed = k5p::wire::Init::parse(&init).expect("an INIT");
    let opened = k5p::handshake::open_init(&P, &crate::world::NETWORK, &wb.secret, &parsed)
        .expect("the responder opens it");
    Played {
        a,
        entropy: ea,
        init,
        resp,
        rmk: *opened.rmk(),
        s_b: P.dh_public(&wb.secret),
    }
}

fn mac16(key: &[u8], bytes: &[u8]) -> [u8; 16] {
    P.mac(key, &[bytes]).expect("a MAC key of a valid length")
}

/// An initiator in AwaitResp, and a script of datagrams for it. The harness plays its
/// responder: it can put a right mac1 on a RESP, a right fmac on a RESP fragment, and
/// seal any 16 bytes as a cookie reply for the INIT. So everything behind those checks
/// is reached with contents the responder never sent.
fn initiator(d: &[u8]) {
    let mut w = played();
    let frag_key = k5p::keys::resp_fragment_key(&P, &w.rmk).expect("a key");
    let init_mac1 = k5p::wire::Init::parse(&w.init).expect("an INIT").mac1();
    let mut now = 0u64;
    let mut rest = d;
    while let Some((flags, bytes)) = next_record(&mut rest, 1500) {
        if flags & TICK != 0 {
            now += 250 * u64::from(1 + (flags >> 4));
            let _ = w.a.tick(&P, now, &mut w.entropy);
        }
        let mut pkt = bytes.to_vec();
        let mut cookie = None;
        if flags & AS_COOKIE != 0 && pkt.len() >= 40 {
            // The record's first 24 bytes as the nonce and the next 16 as a cookie,
            // sealed as the responder would for this INIT.
            let nonce: [u8; 24] = pkt[..24].try_into().expect("24 bytes");
            let mut sealed = [0u8; 32];
            sealed[..16].copy_from_slice(&pkt[24..40]);
            let key = k5p::keys::cookie_seal_key(&P, &w.s_b);
            let tag = P.xaead_seal(&key, &nonce, &init_mac1, &mut sealed[..16]);
            sealed[16..].copy_from_slice(&tag);
            let index = u32::from_le_bytes(w.init[4..8].try_into().expect("4 bytes"));
            cookie = Some(<[u8; 16]>::try_from(&pkt[24..40]).expect("16 bytes"));
            pkt = k5p::wire::build_cookie_reply(index, &nonce, &sealed).to_vec();
        }
        if flags & FIX_RESP != 0 && pkt.len() == k5p::wire::RESP_LEN && pkt[0] == 0x02 {
            let m = mac16(&w.rmk, &pkt[..1340]);
            pkt[1340..1356].copy_from_slice(&m);
        }
        if flags & FIX_RFRAG != 0 && pkt.len() > 28 && pkt[0] == 0x05 {
            let at = pkt.len() - 16;
            let m = mac16(&frag_key[..], &pkt[..at]);
            pkt[at..].copy_from_slice(&m);
        }
        let out = w.a.datagram_in(&P, &pkt, source(1), now, &mut w.entropy);
        assert!(
            out.ip.is_empty()
                && out.control.is_empty()
                && out.probes.is_empty()
                && out.heard.is_empty()
        );
        let sent_conf = out.send.iter().any(|x| x.bytes.first() == Some(&0x04));
        if sent_conf {
            // CONF goes out only for the RESP the responder made, whole or in
            // fragments: every byte the handshake's AEADs and transcript cover is that
            // RESP's. THE BISCUIT is the one field they do not cover: it is the
            // responder's own opaque state, mixed into the transcript after payload 2
            // and protected in flight by mac1 alone, whose key only the two ends can
            // derive. The harness holds that key because it plays the responder, so a
            // RESP with another biscuit and a right mac1 is accepted, and must be: the
            // initiator then returns exactly that biscuit in its CONF.
            const BISCUIT: core::ops::Range<usize> = 1188..1340;
            let same_outside_biscuit = |range: core::ops::Range<usize>, data: &[u8]| {
                range
                    .zip(data)
                    .all(|(at, b)| BISCUIT.contains(&at) || *b == w.resp[at])
            };
            let genuine = if pkt.len() == k5p::wire::RESP_LEN && pkt[0] == 0x02 {
                same_outside_biscuit(0..1340, &pkt[..1340])
            } else {
                k5p::wire::Fragment::parse(&pkt).is_ok_and(|f| {
                    f.of() == FragmentOf::Resp
                        && k5p::wire::fragment_range(f.of(), f.total(), f.index())
                            .is_ok_and(|r| same_outside_biscuit(r, f.data()))
                })
            };
            assert!(
                genuine,
                "the initiator sent CONF for a RESP its responder never made"
            );
            hit(Reached::InitiatorConf);
            if pkt.len() == k5p::wire::RESP_LEN {
                let conf = out
                    .send
                    .iter()
                    .find(|x| x.bytes.first() == Some(&0x04))
                    .expect("the CONF");
                let parsed = k5p::wire::Conf::parse(&conf.bytes).expect("a CONF");
                assert_eq!(
                    &parsed.biscuit()[..],
                    &pkt[BISCUIT],
                    "CONF returns the biscuit of the RESP it answers"
                );
                if pkt[BISCUIT] != w.resp[BISCUIT] {
                    hit(Reached::InitiatorOtherBiscuit);
                }
            }
        } else if flags & FIX_RESP != 0 && pkt.len() == k5p::wire::RESP_LEN && pkt != w.resp {
            hit(Reached::InitiatorRefused);
        }
        // After a cookie reply that opens, the INIT goes out again with a mac2 made
        // with exactly that cookie.
        if let Some(c) = cookie {
            for again in out.send.iter().filter(|x| x.bytes.first() == Some(&0x01)) {
                let parsed = k5p::wire::Init::parse(&again.bytes).expect("an INIT");
                assert!(
                    k5p::handshake::mac2_is_valid(&P, &c, &parsed),
                    "the INIT's mac2 is not made with the cookie just stored"
                );
                hit(Reached::InitiatorCookie);
            }
        }
        assert!(w.a.indexes() <= 8, "sessions pile up");
    }
}

fn initiator_seeds() -> Vec<Vec<u8>> {
    let w = played();
    let mut changed = w.resp.clone();
    changed[600] ^= 0x40;
    let mut flag = w.resp.clone();
    flag[3] ^= 1;
    let mut cookie = vec![0x14; 24];
    cookie.extend_from_slice(&[0xC0; 16]);
    let mut other_biscuit = w.resp.clone();
    other_biscuit[1200] ^= 0x01;
    let mut seeds = vec![
        record(FIX_RESP, &other_biscuit),
        record(0, &w.resp),
        record(FIX_RESP, &changed),
        record(FIX_RESP, &flag),
        record(AS_COOKIE, &cookie),
    ];
    // A changed RESP with a right mac1, then the real one: the first must not spoil the second.
    let mut both = record(FIX_RESP, &changed);
    both.extend(record(TICK, &w.resp));
    seeds.push(both);
    // A cookie, time, and then the RESP.
    let mut later = record(AS_COOKIE, &cookie);
    later.extend(record(TICK | 0x30, &w.resp));
    seeds.push(later);
    // The RESP in two fragments, as a responder answers an INIT that came in two.
    let index = u32::from_le_bytes(w.init[4..8].try_into().expect("4 bytes"));
    let mut pieces = Vec::new();
    for i in 0..2u8 {
        let f = build_fragment(FragmentOf::Resp, 2, i, index, 1, &w.resp).expect("a fragment");
        pieces.extend(record(FIX_RFRAG, &f));
    }
    seeds.push(pieces);
    seeds
}

/// Targets 12 to 17.
pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "responder",
            what: "a responder with the real gate, fed datagrams with and without right MACs: no amplification, nothing kept for a stranger",
            run: responder,
            seeds: responder_seeds,
            shape: Shape {
                fields: &[
                    (0, 1),
                    (1, 2),
                    (3, 1),
                    (4, 1),
                    (5, 1),
                    (6, 1),
                    (7, 4),
                    (11, 32),
                    (3 + INIT_LEN - 32, 16),
                    (3 + INIT_LEN - 16, 16),
                ],
                lengths: &[3 + INIT_LEN, 3 + 64, 3 + 184, 3],
                max_len: 8192,
            },
            max_alloc: 64 * 1024 * 1024,
        },
        Target {
            name: "reassembler",
            what: "fragments into a reassembly and digests into a seen-set: what is joined was given; the bounds per source and prefix",
            run: reassembler,
            seeds: reassembler_seeds,
            shape: Shape {
                fields: &[
                    (0, 1),
                    (1, 1),
                    (2, 1),
                    (3, 1),
                    (4, 1),
                    (5, 1),
                    (6, 1),
                    (7, 1),
                ],
                lengths: &[8, 16, 38],
                max_len: 4096,
            },
            max_alloc: 16 * 1024 * 1024,
        },
        Target {
            name: "lane",
            what: "one lane under sends, phase changes, replays, changed copies, forgeries and time: the lane checker's properties",
            run: lane,
            seeds: || {
                vec![
                    vec![0, 0, 7, 2, 0, 1, 0, 7, 2, 0],
                    vec![0, 1, 1, 1, 0, 7, 5, 31, 2, 0, 6],
                    vec![0, 0, 0, 3, 1, 20, 4, 4, 5, 9, 1, 2, 2, 7, 1, 1, 0, 7],
                    vec![
                        0, 7, 4, 2, 200, 0, 4, 3, 201, 0, 4, 5, 202, 0, 5, 10, 4, 2, 203, 0,
                    ],
                ]
            },
            shape: Shape {
                fields: &[(0, 1), (1, 1), (2, 1), (3, 2)],
                lengths: &[4, 16, 64],
                max_len: 512,
            },
            max_alloc: 8 * 1024 * 1024,
        },
        Target {
            name: "session_receive",
            what: "a session's receive path on packets that authenticate, for every kind of session: only what that session may carry comes out",
            run: session_receive,
            seeds: session_seeds,
            shape: Shape {
                fields: &[
                    (0, 1),
                    (1, 1),
                    (2, 2),
                    (4, 4),
                    (8, 1),
                    (9, 1),
                    (10, 2),
                    (12, 2),
                    (14, 2),
                ],
                lengths: &[1, 4, 20, 36],
                max_len: 8192,
            },
            max_alloc: 16 * 1024 * 1024,
        },
        Target {
            name: "initiator",
            what: "an initiator in AwaitResp fed RESPs, RESP fragments and cookie replies with right MACs: CONF only for the RESP its responder made",
            run: initiator,
            seeds: initiator_seeds,
            shape: Shape {
                fields: &[
                    (0, 1),
                    (1, 2),
                    (3, 1),
                    (4, 1),
                    (5, 1),
                    (6, 1),
                    (7, 4),
                    (11, 4),
                    (15, 32),
                    (3 + 1188, 152),
                    (3 + 1340, 16),
                    (3 + 1356, 16),
                ],
                lengths: &[3 + 1372, 3 + 64, 3 + 40, 3],
                max_len: 8192,
            },
            max_alloc: 64 * 1024 * 1024,
        },
        Target {
            name: "endpoint_pair",
            what: "two endpoints under any schedule of sends, deliveries, losses, duplicates, corruption and time: each thing delivered once, from the peer, on a session that may carry it",
            run: endpoint_pair,
            seeds: endpoint_seeds,
            shape: Shape {
                fields: &[(0, 1), (1, 1), (2, 1), (3, 1)],
                lengths: &[4, 10, 32],
                max_len: 256,
            },
            max_alloc: 256 * 1024 * 1024,
        },
    ]
}

/// Used by a seed above; kept so that the cookie helper is exercised where a seed needs it.
#[allow(dead_code)]
fn _cookie(src: &k5p::responder::Source) -> [u8; 16] {
    cookie_of(src)
}
