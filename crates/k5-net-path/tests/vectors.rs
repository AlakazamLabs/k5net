//! `spec/k5p-paths-v1.md` §11: the positive vectors PV1 to PV8, each named by its id.
//!
//! The fixed inputs are §11's: tokens `31…`, tags `32…`, the addresses `192.0.2.1:51820`,
//! `198.51.100.7:40000` and `[2001:db8::1]:51820`. What §11 does not fix is said where it
//! is used: whole sealed packets need K5P's set 1
//! session keys and a lane, phase and counter that §11 doesn't give, so PV1 and PV2 check
//! the plaintexts and the lengths on the wire, not sealed bytes.

mod common;

use std::collections::BTreeMap;

use common::*;
use k5net_path::addr::Addr;
use k5net_path::timing::{self, LADDER, Rtt};
use k5net_path::wire::{self, Cand, LaneRecord, Probe, Report, ReportRecord};
use k5net_path::*;

fn a1() -> Addr {
    Addr::v4([192, 0, 2, 1], 51820)
}
fn a2() -> Addr {
    Addr::v4([198, 51, 100, 7], 40000)
}
fn a3() -> Addr {
    let mut ip = [0u8; 16];
    ip[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    ip[15] = 1;
    Addr::v6(ip, 51820)
}

/// The 18 bytes of 192.0.2.1:51820, written out by hand.
const A1_BYTES: [u8; 18] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1, 0x6c, 0xca,
];

#[test]
fn pv1_the_smallest_request_and_its_response() {
    let req = Probe::Request {
        token: [0x31; 8],
        tag: [0x32; 4],
        len: 48,
    };
    let mut want = vec![1u8, 0, 0, 0];
    want.extend([0x31; 8]);
    want.extend([0x32; 4]);
    want.extend([0u8; 32]);
    assert_eq!(req.to_vec(), want);
    assert_eq!(req.wire_len(), 80, "16 header, 48 plaintext, 16 tag");

    let resp = Probe::Response {
        token: [0x31; 8],
        tag: [0x32; 4],
        observed: a1(),
        req_len: 80,
    };
    let mut want = vec![2u8, 0, 0, 0];
    want.extend([0x31; 8]);
    want.extend([0x32; 4]);
    want.extend(A1_BYTES);
    // The port's two bytes: 51820 = 0xCA6C, little-endian.
    assert_eq!(&want[32..34], &[0x6c, 0xca]);
    want.extend([80, 0]);
    want.extend([0u8; 12]);
    assert_eq!(resp.to_vec(), want);
    assert_eq!(resp.wire_len(), 80);
    assert_eq!(Probe::parse(&want), Ok(resp));
}

#[test]
fn pv2_a_1408_byte_request_and_the_ladder() {
    let req = Probe::Request {
        token: [0x31; 8],
        tag: [0x32; 4],
        len: 1376,
    };
    let b = req.to_vec();
    assert_eq!(b.len(), 1376);
    assert_eq!(req.wire_len(), 1408);
    assert!(b[16..].iter().all(|x| *x == 0), "zero padding");
    let resp = Probe::Response {
        token: [0x31; 8],
        tag: [0x32; 4],
        observed: a1(),
        req_len: 1408,
    };
    let r = resp.to_vec();
    assert_eq!(&r[34..36], &[0x80, 0x05], "1408 = 0x0580");
    assert_eq!(r.len(), 48, "a response is never larger than its request");
    let plaintexts: Vec<usize> = LADDER.iter().map(|s| s - 32).collect();
    assert_eq!(plaintexts, [1200, 1376, 1408, 1440, 3968, 8912]);
    assert!(plaintexts.iter().all(|p| p % 16 == 0));
    assert!(LADDER.iter().all(|s| (s - 32) % 16 == 0));
}

#[test]
fn pv3_a_cand_with_three_records_and_its_ack() {
    // §11 fixes the addresses, not their kinds or lanes: host on lane 0, reflexive on
    // lane 0, host on lane 1.
    let c = Cand {
        generation: 1,
        records: vec![host(0, a1()), reflexive(0, a2()), host(1, a3())],
    };
    let b = c.to_bytes().unwrap();
    assert_eq!(b.len(), 8 + 3 * 20);
    assert_eq!(&b[..8], &[1, 0, 0, 0, 3, 0, 0, 0]);
    assert_eq!(&b[8..10], &[1, 0]);
    assert_eq!(&b[10..28], &A1_BYTES);
    assert_eq!(&b[28..30], &[2, 0]);
    assert_eq!(&b[46..48], &[0x40, 0x9c], "40000 = 0x9C40");
    assert_eq!(&b[48..50], &[1, 1]);
    assert_eq!(&b[50..54], &[0x20, 0x01, 0x0d, 0xb8]);
    assert_eq!(Cand::parse(&b), Ok(c));
    assert_eq!(wire::cand_ack(1), [1, 0, 0, 0]);
    assert_eq!(wire::parse_cand_ack(&[1, 0, 0, 0]), Ok(1));
}

#[test]
fn pv4_a_report_with_two_records() {
    let r = Report {
        lanes: Vec::new(),
        records: vec![
            ReportRecord {
                tag: [0x32; 4],
                rx_packets: 1000,
                rx_bytes: 1_400_000,
                rx_rate: 70_000,
            },
            ReportRecord {
                tag: [0x33; 4],
                rx_packets: 0,
                rx_bytes: 0,
                rx_rate: 0,
            },
        ],
    };
    let b = r.to_bytes().unwrap();
    assert_eq!(b.len(), 4 + 2 * 24);
    assert_eq!(&b[..4], &[2, 0, 0, 0]);
    assert_eq!(&b[4..8], &[0x32; 4]);
    assert_eq!(&b[8..16], &1000u64.to_le_bytes());
    assert_eq!(&b[16..24], &1_400_000u64.to_le_bytes());
    assert_eq!(&b[24..28], &70_000u32.to_le_bytes());
    assert_eq!(Report::parse(&b), Ok(r));
}

/// Draft 10's `REPORT` with lane records (§7.3): `n[1] m[1] reserved[2]`, the `n` tag
/// records, then `m` lane records of 20 bytes (`lane[1] reserved[3] settled[8]
/// count[8]`), exactly `4 + 24n + 20m` bytes; it round-trips, and every malformed form
/// is refused.
#[test]
fn pv4_a_report_with_lane_records_and_its_refusals() {
    let rec = ReportRecord {
        tag: [0x32; 4],
        rx_packets: 1000,
        rx_bytes: 1_400_000,
        rx_rate: 70_000,
    };
    let r = Report {
        records: vec![rec],
        lanes: vec![
            LaneRecord {
                lane: 0,
                settled: 0x0102_0304_0506_0708,
                count: 5_000,
            },
            LaneRecord {
                lane: 3,
                settled: 7,
                count: 8,
            },
        ],
    };
    let b = r.to_bytes().unwrap();
    assert_eq!(b.len(), 4 + 24 + 2 * 20);
    assert_eq!(&b[..4], &[1, 2, 0, 0]);
    assert_eq!(&b[28..32], &[0, 0, 0, 0]);
    assert_eq!(&b[32..40], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(&b[40..48], &5_000u64.to_le_bytes());
    assert_eq!(&b[48..52], &[3, 0, 0, 0]);
    assert_eq!(Report::parse(&b), Ok(r.clone()));
    // With no lane records it is draft 9's body, byte for byte.
    let plain = Report {
        records: vec![rec],
        lanes: Vec::new(),
    };
    assert_eq!(plain.to_bytes().unwrap()[..4], [1, 0, 0, 0]);
    // 8 lane records at most; at least one tag record.
    let eight = Report {
        records: vec![rec],
        lanes: vec![r.lanes[1]; 8],
    };
    assert_eq!(Report::parse(&eight.to_bytes().unwrap()), Ok(eight.clone()));
    let nine = Report {
        records: vec![rec],
        lanes: vec![r.lanes[1]; 9],
    };
    assert_eq!(nine.to_bytes(), None);
    let mut bad = eight.to_bytes().unwrap();
    bad[1] = 9;
    bad.extend([0u8; 20]);
    assert_eq!(Report::parse(&bad), Err(wire::Malformed::Count));
    let none = Report {
        records: Vec::new(),
        lanes: r.lanes.clone(),
    };
    assert_eq!(none.to_bytes(), None);
    // The exact-length rule: a byte more, a byte less, a lane record missing or extra.
    for (cut, extra) in [(0usize, 1usize), (1, 0), (20, 0), (0, 20)] {
        let mut x = b.clone();
        x.truncate(x.len() - cut);
        x.extend(std::iter::repeat_n(0u8, extra));
        assert_eq!(
            Report::parse(&x),
            Err(wire::Malformed::Length),
            "-{cut} +{extra}"
        );
    }
    // Reserved bytes: the header's, and each lane record's.
    for at in [2usize, 3, 29, 30, 31, 49, 50, 51] {
        let mut x = b.clone();
        x[at] = 1;
        assert_eq!(
            Report::parse(&x),
            Err(wire::Malformed::Reserved),
            "byte {at}"
        );
    }
    assert_eq!(Report::parse(&[1, 0, 0]), Err(wire::Malformed::Length));
}

#[test]
fn pv5_the_probing_schedule_of_one_path() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    // Traffic keeps the probing on (§3), an IP packet every 10 seconds; nothing answers.
    let mut acts = m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let t0 = m.now;
    acts.extend(m.cand(PEER, S, 1, &[host(0, a2())]));
    let mut at: Vec<u64> = requests(&acts).iter().map(|_| 0).collect();
    let mut last_ip = 0;
    while at.len() < 12 && m.now < 400_000 {
        let Some(d) = m.pm.next_deadline(m.now) else {
            break;
        };
        m.now = m.now.max(d.min(last_ip + 10_000));
        let mut out = Vec::new();
        if m.now >= last_ip + 10_000 {
            out.extend(m.ip_in(PEER, S, Via::Relayed(RelayId(99))));
            last_ip = m.now;
        }
        m.pm.tick(m.now, &mut m.rng, &mut out);
        for r in requests(&out) {
            assert_eq!(r.via, direct(a2()));
            at.push(m.now - t0);
        }
    }
    assert_eq!(
        at,
        [
            0, 300, 600, 1_600, 3_600, 7_600, 15_600, 31_600, 63_600, 123_600, 183_600, 243_600
        ]
    );
    // At most 8 requests, 640 bytes, in any 60 seconds (§3).
    for w in at.windows(9) {
        assert!(w[8] - w[0] >= 60_000, "{w:?}");
    }
}

#[test]
fn pv6_round_trip_time() {
    // Worked by hand from RFC 6298 (α = 1/8, β = 1/4), in milliseconds.
    let mut r = Rtt::default();
    assert_eq!(r.rto_ms(), 500, "no measurement yet");
    r.sample(100);
    assert_eq!(
        (r.srtt_us(), r.rttvar_us(), r.rto_ms()),
        (Some(100_000), 50_000, 300)
    );
    r.sample(120);
    // rttvar = 3/4·50 + 1/4·20 = 42.5; srtt = 7/8·100 + 1/8·120 = 102.5; rto = 272.5.
    assert_eq!(
        (r.srtt_us(), r.rttvar_us(), r.rto_ms()),
        (Some(102_500), 42_500, 273)
    );
    r.sample(80);
    // rttvar = 3/4·42.5 + 1/4·22.5 = 37.5; srtt = 7/8·102.5 + 10 = 99.6875; rto = 249.6875.
    assert_eq!(
        (r.srtt_us(), r.rttvar_us(), r.rto_ms()),
        (Some(99_687), 37_500, 250)
    );
    // A sample that would give less than 25 ms: 5 ms, so rto = 15 → 25.
    let mut r = Rtt::default();
    r.sample(5);
    assert_eq!(
        (r.srtt_us(), r.rttvar_us(), r.rto_ms()),
        (Some(5_000), 2_500, 25)
    );
    // And the ceiling: 2 s gives 6 s → 3 s.
    let mut r = Rtt::default();
    r.sample(2_000);
    assert_eq!(r.rto_ms(), 3_000);
}

#[test]
fn pv7_inner_sizes_and_relayed_datagrams() {
    for (size, inner, relayed) in [
        (1232, 1280, 1242),
        (1408, 1376, 1418),
        (1472, 1440, 1482),
        (8944, 8912, 8954),
    ] {
        assert_eq!(timing::inner_max(size), inner, "{size}");
        // The relayed datagram is 10 bytes more than the K5P packet (Relay §5).
        assert_eq!(size + 10, relayed);
        for via in [direct(a1()), Via::Relayed(RelayId(1))] {
            let s = Send {
                path: PathId(1),
                via,
                socket_lane: 0,
                size,
            };
            assert_eq!(s.inner_max(), inner);
        }
    }
}

#[test]
fn pv8_hub_reported_addresses() {
    let hub = |n: u8| -> PeerId {
        let mut id = [0u8; 16];
        id[0] = n;
        id
    };
    let other_port = Addr {
        port: 40001,
        ..a2()
    };
    let cases: Vec<(BTreeMap<PeerId, Addr>, Option<Addr>)> = vec![
        // Two hubs agreeing.
        ([(hub(1), a2()), (hub(2), a2())].into(), Some(a2())),
        // Two hubs differing in port: the smaller id's.
        ([(hub(2), other_port), (hub(1), a2())].into(), Some(a2())),
        // Two differing in IP: none.
        ([(hub(1), a1()), (hub(2), a2())].into(), None),
    ];
    for (reports, want) in cases {
        let mut m = M::new(Config::default());
        m.ev(Input::Locals(&[local(1, 0, me())]));
        for h in reports.keys() {
            m.peer(*h, true, &[Addr::v4([198, 19, 0, h[0]], 7000)]);
        }
        let mut sess = 0x40;
        for (h, observed) in &reports {
            sess += 1;
            let mut acts = m.up(*h, sess, SessionKind::Normal, 1);
            acts.extend(m.run(m.now + 1));
            let r = requests(&acts)
                .into_iter()
                .find(|r| r.peer == *h)
                .expect("the hub is probed");
            m.answer(&r, *observed);
        }
        assert_eq!(m.pm.hub_reported(L0), want, "{reports:?}");
        // And the list carries it as a reflexive candidate (§7.1).
        m.peer(PEER, false, &[]);
        m.up(PEER, S, SessionKind::Normal, 1);
        let list = m.pm.wanted_list(&PEER, Table::Pair).unwrap();
        let refl: Vec<Addr> = list
            .iter()
            .filter(|r| r.kind == 2)
            .map(|r| r.addr)
            .collect();
        assert_eq!(refl, want.into_iter().collect::<Vec<_>>());
    }
}
