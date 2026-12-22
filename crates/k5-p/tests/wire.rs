//! Tests of the wire formats: round trips, exact lengths, and every header check.

use k5p::wire::*;

/// A small deterministic generator, so the tests need no dependency and no clock.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn fill(&mut self, b: &mut [u8]) {
        for x in b.iter_mut() {
            *x = self.next() as u8;
        }
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.fill(&mut a);
        a
    }
}

fn sample_init(g: &mut Gen) -> [u8; INIT_LEN] {
    let e_i = g.array::<32>();
    let ek = g.array::<1200>();
    let s = g.array::<48>();
    let p1 = g.array::<80>();
    let mut m = build_init(&InitParts {
        suite: Suite::ChaChaPoly,
        sender_index: g.next() as u32,
        e_i: &e_i,
        sealed_ek: &ek,
        sealed_s: &s,
        sealed_payload1: &p1,
    });
    set_init_mac1(&mut m, &g.array());
    set_init_mac2(&mut m, &g.array());
    m
}

fn sample_resp(g: &mut Gen) -> [u8; RESP_LEN] {
    let e_r = g.array::<32>();
    let ct = g.array::<1104>();
    let p2 = g.array::<40>();
    let biscuit = g.array::<BISCUIT_LEN>();
    let mut m = build_resp(&RespParts {
        suite: Suite::AesGcm,
        restricted: true,
        sender_index: g.next() as u32,
        receiver_index: g.next() as u32,
        e_r: &e_r,
        sealed_ct: &ct,
        sealed_payload2: &p2,
        biscuit: &biscuit,
    });
    set_resp_mac1(&mut m, &g.array());
    m
}

#[test]
fn packet_type_needs_16_bytes_and_a_known_first_byte() {
    assert_eq!(PacketType::of(&[0x01; 15]), Err(WireError::Length));
    assert_eq!(PacketType::of(&[0x00; 16]), Err(WireError::Type));
    assert_eq!(PacketType::of(&[0x08; 16]), Err(WireError::Type));
    assert_eq!(PacketType::of(&[0xff; 16]), Err(WireError::Type));
    for (b, t) in [
        (1u8, PacketType::Init),
        (2, PacketType::Resp),
        (3, PacketType::CookieReply),
        (4, PacketType::Conf),
        (5, PacketType::Fragment),
        (6, PacketType::Transport),
        (7, PacketType::CookieRequest),
    ] {
        assert_eq!(PacketType::of(&[b; 16]), Ok(t));
    }
}

#[test]
fn init_round_trip_and_offsets() {
    let mut g = Gen(1);
    let m = sample_init(&mut g);
    let p = Init::parse(&m).expect("a built INIT parses");
    assert_eq!(p.suite(), Suite::ChaChaPoly);
    assert_eq!(p.sender_index().to_le_bytes(), m[4..8]);
    assert_eq!(p.header(), &m[0..8]);
    assert_eq!(p.e_i(), m[8..40]);
    assert_eq!(p.sealed_ek(), &m[40..1240]);
    assert_eq!(p.sealed_s(), &m[1240..1288]);
    assert_eq!(p.sealed_payload1(), &m[1288..1368]);
    assert_eq!(p.mac1_input(), &m[..1368]);
    assert_eq!(p.mac1(), m[1368..1384]);
    assert_eq!(p.mac2_input(), &m[..1384]);
    assert_eq!(p.mac2(), m[1384..1400]);
    assert_eq!(p.as_bytes(), &m);
}

#[test]
fn init_refuses_every_bad_header() {
    let mut g = Gen(2);
    let m = sample_init(&mut g);
    assert_eq!(Init::parse(&m[..1399]).unwrap_err(), WireError::Length);
    let mut long = m.to_vec();
    long.push(0);
    assert_eq!(Init::parse(&long).unwrap_err(), WireError::Length);
    let mut x = m;
    x[0] = 0x02;
    assert_eq!(Init::parse(&x).unwrap_err(), WireError::Type);
    let mut x = m;
    x[1] = 2;
    assert_eq!(Init::parse(&x).unwrap_err(), WireError::Version);
    for bad in [0u8, 3, 255] {
        let mut x = m;
        x[2] = bad;
        assert_eq!(Init::parse(&x).unwrap_err(), WireError::Suite);
    }
    for bit in 0..8 {
        let mut x = m;
        x[3] = 1 << bit;
        assert_eq!(Init::parse(&x).unwrap_err(), WireError::Reserved);
    }
}

#[test]
fn payload1_round_trip_and_checks() {
    let mut g = Gen(3);
    for lanes in 1..=8u8 {
        for join in [false, true] {
            let p = Payload1 {
                roster_epoch: g.next(),
                roster_head: g.array(),
                pair_key_id: g.array(),
                lanes_offered: lanes,
                join,
                invite_id: g.array(),
            };
            let e = p.encode();
            assert_eq!(Payload1::decode(&e), Ok(p));
            assert!(e[34..].iter().all(|&b| b == 0));
        }
    }
    let base = Payload1 {
        roster_epoch: 7,
        roster_head: [1; 8],
        pair_key_id: [2; 8],
        lanes_offered: 4,
        join: false,
        invite_id: [0; 8],
    }
    .encode();
    for lanes in [0u8, 9, 255] {
        let mut x = base;
        x[24] = lanes;
        assert_eq!(Payload1::decode(&x), Err(WireError::Value));
    }
    for bit in 1..8 {
        let mut x = base;
        x[25] = 1 << bit;
        assert_eq!(Payload1::decode(&x), Err(WireError::Reserved));
    }
    for i in 34..64 {
        let mut x = base;
        x[i] = 1;
        assert_eq!(Payload1::decode(&x), Err(WireError::Reserved));
    }
}

#[test]
fn resp_round_trip_and_offsets() {
    let mut g = Gen(4);
    let m = sample_resp(&mut g);
    let p = Resp::parse(&m).expect("a built RESP parses");
    assert_eq!(p.suite(), Suite::AesGcm);
    assert!(p.restricted());
    assert_eq!(p.sender_index().to_le_bytes(), m[4..8]);
    assert_eq!(p.receiver_index().to_le_bytes(), m[8..12]);
    assert_eq!(p.header(), &m[0..12]);
    assert_eq!(p.e_r(), m[12..44]);
    assert_eq!(p.sealed_ct(), &m[44..1148]);
    assert_eq!(p.sealed_payload2(), &m[1148..1188]);
    assert_eq!(p.biscuit(), &m[1188..1340]);
    assert_eq!(p.mac1_input(), &m[..1340]);
    assert_eq!(p.mac1(), m[1340..1356]);
    assert!(m[1356..].iter().all(|&b| b == 0));
}

#[test]
fn resp_refuses_every_bad_header_and_a_set_mac2() {
    let mut g = Gen(5);
    let m = sample_resp(&mut g);
    assert_eq!(Resp::parse(&m[..1371]).unwrap_err(), WireError::Length);
    let mut x = m;
    x[0] = 0x01;
    assert_eq!(Resp::parse(&x).unwrap_err(), WireError::Type);
    let mut x = m;
    x[1] = 0;
    assert_eq!(Resp::parse(&x).unwrap_err(), WireError::Version);
    let mut x = m;
    x[2] = 9;
    assert_eq!(Resp::parse(&x).unwrap_err(), WireError::Suite);
    for bit in 1..8 {
        let mut x = m;
        x[3] |= 1 << bit;
        assert_eq!(Resp::parse(&x).unwrap_err(), WireError::Reserved);
    }
    for i in 1356..1372 {
        let mut x = m;
        x[i] = 1;
        assert_eq!(Resp::parse(&x).unwrap_err(), WireError::Reserved);
    }
    let mut x = m;
    x[3] = 0;
    assert!(!Resp::parse(&x).expect("flag clear parses").restricted());
}

#[test]
fn payload2_round_trip_and_checks() {
    let p = Payload2 {
        roster_epoch: 99,
        roster_head: [7; 8],
        lanes_agreed: 3,
    };
    let e = p.encode();
    assert_eq!(Payload2::decode(&e, 8), Ok(p));
    assert_eq!(Payload2::decode(&e, 3), Ok(p));
    assert_eq!(Payload2::decode(&e, 2), Err(WireError::Value));
    let mut x = e;
    x[16] = 0;
    assert_eq!(Payload2::decode(&x, 8), Err(WireError::Value));
    for i in 17..24 {
        let mut x = e;
        x[i] = 1;
        assert_eq!(Payload2::decode(&x, 8), Err(WireError::Reserved));
    }
}

#[test]
fn biscuit_plain_round_trip_and_checks() {
    let mut g = Gen(6);
    let p = BiscuitPlain {
        kind: PrincipalKind::Join,
        restricted: false,
        previous_static: false,
        submitted_static: false,
        behind_on_roster: false,
        suite: Suite::ChaChaPoly,
        lanes: 8,
        index_i: g.next() as u32,
        principal: g.array(),
        pair_key_id: g.array(),
        s_i: g.array(),
        ck: g.array(),
        h: g.array(),
    };
    let e = p.encode();
    assert_eq!(e.len(), BISCUIT_PLAIN_LEN);
    assert!(BiscuitPlain::decode(&e) == Ok(p));
    let mut x = e;
    x[0] = 2;
    assert!(BiscuitPlain::decode(&x) == Err(WireError::Value));
    // Bit 1 of `flags` is defined since draft 42 (the INIT was addressed to the
    // previous static key) and bit 2 since draft 101 (to a key submitted and not yet
    // applied). An INIT is addressed to one key, so the two are never both set. Bit 3
    // is defined since draft 106 (the INIT's payload showed a roster epoch above this
    // machine's own); bit 4 and above are reserved.
    let mut x = e;
    x[1] = 2;
    assert!(
        BiscuitPlain::decode(&x)
            .is_ok_and(|b| b.previous_static && !b.submitted_static && !b.restricted)
    );
    let mut x = e;
    x[1] = 4;
    assert!(
        BiscuitPlain::decode(&x)
            .is_ok_and(|b| b.submitted_static && !b.previous_static && !b.restricted)
    );
    let mut x = e;
    x[1] = 5;
    assert!(BiscuitPlain::decode(&x).is_ok_and(|b| b.submitted_static && b.restricted));
    assert!(BiscuitPlain::decode(&x).map(|b| b.encode()[1]) == Ok(5));
    let mut x = e;
    x[1] = 8;
    assert!(BiscuitPlain::decode(&x).is_ok_and(|b| {
        b.behind_on_roster && !b.submitted_static && !b.previous_static && !b.restricted
    }));
    let mut x = e;
    x[1] = 13;
    assert!(
        BiscuitPlain::decode(&x)
            .is_ok_and(|b| b.behind_on_roster && b.submitted_static && b.restricted)
    );
    assert!(BiscuitPlain::decode(&x).map(|b| b.encode()[1]) == Ok(13));
    for reserved in [6u8, 7, 14, 0x10, 0x80] {
        let mut x = e;
        x[1] = reserved;
        assert!(BiscuitPlain::decode(&x) == Err(WireError::Reserved));
    }
    let mut x = e;
    x[2] = 0;
    assert!(BiscuitPlain::decode(&x) == Err(WireError::Suite));
    for lanes in [0u8, 9] {
        let mut x = e;
        x[3] = lanes;
        assert!(BiscuitPlain::decode(&x) == Err(WireError::Value));
    }
    // The debug form never shows the chaining key.
    let shown = format!("{p:?}");
    assert!(!shown.contains("ck"));
    let mut b = [0u8; BISCUIT_LEN];
    b[..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(biscuit_no(&b), 0x0102_0304_0506_0708);
}

#[test]
fn conf_round_trip_and_checks() {
    let mut g = Gen(7);
    let biscuit = g.array::<BISCUIT_LEN>();
    let mut m = build_conf(Suite::AesGcm, 0xdead_beef, &biscuit);
    let tag = g.array();
    set_conf_tag(&mut m, &tag);
    let p = Conf::parse(&m).expect("a built CONF parses");
    assert_eq!(p.suite(), Suite::AesGcm);
    assert_eq!(p.receiver_index(), 0xdead_beef);
    assert_eq!(p.biscuit(), biscuit);
    assert_eq!(p.aad(), &m[..168]);
    assert_eq!(p.tag(), tag);
    assert_eq!(p.as_bytes(), &m);

    assert_eq!(Conf::parse(&m[..183]).unwrap_err(), WireError::Length);
    let mut x = m;
    x[0] = 0x06;
    assert_eq!(Conf::parse(&x).unwrap_err(), WireError::Type);
    let mut x = m;
    x[1] = 0;
    assert_eq!(Conf::parse(&x).unwrap_err(), WireError::Suite);
    // lane, phase and each byte of the counter must be zero.
    for i in [2usize, 3, 8, 9, 10, 11, 12, 13, 14, 15] {
        let mut x = m;
        x[i] = 1;
        assert_eq!(Conf::parse(&x).unwrap_err(), WireError::Value);
    }
}

#[test]
fn cookie_reply_round_trip_and_checks() {
    let mut g = Gen(8);
    let nonce = g.array();
    let sealed = g.array();
    let m = build_cookie_reply(42, &nonce, &sealed);
    let p = CookieReply::parse(&m).expect("a built cookie reply parses");
    assert_eq!(p.receiver_index(), 42);
    assert_eq!(p.nonce(), nonce);
    assert_eq!(p.sealed_cookie(), sealed);
    assert_eq!(CookieReply::parse(&m[..63]).unwrap_err(), WireError::Length);
    let mut x = m;
    x[0] = 0x07;
    assert_eq!(CookieReply::parse(&x).unwrap_err(), WireError::Type);
    for i in 1..4 {
        let mut x = m;
        x[i] = 1;
        assert_eq!(CookieReply::parse(&x).unwrap_err(), WireError::Reserved);
    }
}

#[test]
fn cookie_request_round_trip_and_checks() {
    let mut g = Gen(9);
    let mut m = build_cookie_request(7);
    let mac1 = g.array();
    set_cookie_request_mac1(&mut m, &mac1);
    let p = CookieRequest::parse(&m).expect("a built cookie request parses");
    assert_eq!(p.sender_index(), 7);
    assert_eq!(p.mac1_input(), &m[..48]);
    assert_eq!(p.mac1(), mac1);
    assert_eq!(
        m.len(),
        COOKIE_REPLY_LEN,
        "a request is exactly as large as its reply"
    );
    assert_eq!(
        CookieRequest::parse(&m[..63]).unwrap_err(),
        WireError::Length
    );
    let mut x = m;
    x[0] = 0x03;
    assert_eq!(CookieRequest::parse(&x).unwrap_err(), WireError::Type);
    let mut x = m;
    x[1] = 2;
    assert_eq!(CookieRequest::parse(&x).unwrap_err(), WireError::Version);
    for i in (2..4).chain(8..48) {
        let mut x = m;
        x[i] = 0x80;
        assert_eq!(CookieRequest::parse(&x).unwrap_err(), WireError::Reserved);
    }
}

#[test]
fn fragment_sizes_are_the_ones_the_specification_lists() {
    // (message, total) -> the length of each fragment on the wire.
    let cases: [(FragmentOf, u8, &[usize]); 6] = [
        (FragmentOf::Init, 2, &[728, 728]),
        (FragmentOf::Init, 3, &[495, 495, 494]),
        (FragmentOf::Init, 4, &[378, 378, 378, 378]),
        (FragmentOf::Resp, 2, &[714, 714]),
        (FragmentOf::Resp, 3, &[486, 486, 484]),
        (FragmentOf::Resp, 4, &[371, 371, 371, 371]),
    ];
    for (of, total, sizes) in cases {
        let mut covered = 0;
        for (index, want) in sizes.iter().enumerate() {
            let r = fragment_range(of, total, index as u8).expect("in range");
            assert_eq!(r.start, covered, "slices are contiguous");
            covered = r.end;
            assert_eq!(FRAGMENT_HEADER_LEN + r.len() + TAG_LEN, *want);
        }
        assert_eq!(covered, of.message_len(), "slices cover the whole message");
    }
    for total in [0u8, 1, 5, 15] {
        assert_eq!(
            fragment_range(FragmentOf::Init, total, 0),
            Err(WireError::Value)
        );
    }
    assert_eq!(
        fragment_range(FragmentOf::Init, 3, 3),
        Err(WireError::Value)
    );
}

#[test]
fn fragments_round_trip_and_rejoin() {
    let mut g = Gen(10);
    let init = sample_init(&mut g);
    let resp = sample_resp(&mut g);
    for (of, message) in [(FragmentOf::Init, &init[..]), (FragmentOf::Resp, &resp[..])] {
        for total in 2..=4u8 {
            let mut joined = Vec::new();
            for index in 0..total {
                let f = build_fragment(of, total, index, 0x1111_2222, 5, message).expect("builds");
                let p = Fragment::parse(&f).expect("a built fragment parses");
                assert_eq!(p.of(), of);
                assert_eq!(p.index(), index);
                assert_eq!(p.total(), total);
                assert_eq!(p.frag_id(), 0x1111_2222);
                assert_eq!(p.msg_id(), 5);
                assert_eq!(p.fmac(), [0u8; TAG_LEN]);
                assert_eq!(p.fmac_input(), &f[..f.len() - TAG_LEN]);
                joined.extend_from_slice(p.data());

                // One byte more or less is not this fragment.
                assert_eq!(
                    Fragment::parse(&f[..f.len() - 1]).unwrap_err(),
                    WireError::Length
                );
                let mut longer = f.clone();
                longer.push(0);
                assert_eq!(Fragment::parse(&longer).unwrap_err(), WireError::Length);
            }
            assert_eq!(joined, message);
        }
    }
    assert_eq!(
        build_fragment(FragmentOf::Init, 2, 0, 1, 0, &resp).unwrap_err(),
        WireError::Length
    );
}

#[test]
fn fragment_refuses_every_bad_header() {
    let mut g = Gen(11);
    let init = sample_init(&mut g);
    let f = build_fragment(FragmentOf::Init, 2, 1, 1, 0, &init).expect("builds");
    assert_eq!(Fragment::parse(&f[..27]).unwrap_err(), WireError::Length);
    let mut x = f.clone();
    x[0] = 0x01;
    assert_eq!(Fragment::parse(&x).unwrap_err(), WireError::Type);
    let mut x = f.clone();
    x[1] = 0;
    assert_eq!(Fragment::parse(&x).unwrap_err(), WireError::Version);
    for msg in [0u8, 3, 0xff] {
        let mut x = f.clone();
        x[2] = msg;
        assert_eq!(Fragment::parse(&x).unwrap_err(), WireError::Value);
    }
    // total 1, total 5, and an index not below the total.
    for ft in [0x01u8, 0x05, 0x22, 0x32, 0x44] {
        let mut x = f.clone();
        x[3] = ft;
        assert_eq!(Fragment::parse(&x).unwrap_err(), WireError::Value);
    }
}

#[test]
fn transport_round_trip_and_checks() {
    let h = TransportHeader {
        class: Class::LatencyCritical,
        probe: true,
        lane: 3,
        phase: 200,
        receiver_index: 0x0a0b_0c0d,
        counter: 0x1122_3344_5566_7788,
    };
    let e = h.encode();
    assert_eq!(e[0], 0x06);
    assert_eq!(e[1], 0b110);
    let mut packet = e.to_vec();
    packet.extend_from_slice(&[0xaa; 48]);
    let p = Transport::parse(&packet).expect("parses");
    assert_eq!(p.header, h);
    assert_eq!(p.aad, &e[..]);
    assert_eq!(p.sealed, &[0xaa; 48][..]);

    // The smallest packet: a header and a tag, 32 bytes.
    assert!(Transport::parse(&packet[..32]).is_ok());
    assert_eq!(
        Transport::parse(&packet[..31]).unwrap_err(),
        WireError::Length
    );
    // The sealed part is a whole number of 16-byte blocks.
    for cut in 1..16 {
        assert_eq!(
            Transport::parse(&packet[..packet.len() - cut]).unwrap_err(),
            WireError::Length
        );
    }
    let mut x = packet.clone();
    x[0] = 0x04;
    assert_eq!(Transport::parse(&x).unwrap_err(), WireError::Type);
    for bit in 3..8 {
        let mut x = packet.clone();
        x[1] |= 1 << bit;
        assert_eq!(Transport::parse(&x).unwrap_err(), WireError::Reserved);
    }
    for (bits, class) in [
        (0u8, Class::Ip),
        (1, Class::Stream),
        (2, Class::LatencyCritical),
        (3, Class::Reserved),
    ] {
        let mut x = packet.clone();
        x[1] = bits;
        let p = Transport::parse(&x).expect("parses");
        assert_eq!(p.header.class, class);
        assert!(!p.header.probe);
    }
}

#[test]
fn padded_len_rounds_up_to_16() {
    assert_eq!(padded_len(0), 0);
    assert_eq!(padded_len(1), 16);
    assert_eq!(padded_len(16), 16);
    assert_eq!(padded_len(17), 32);
    assert_eq!(padded_len(1280), 1280);
}

#[test]
fn control_frame_round_trip_and_padding() {
    let mut g = Gen(12);
    for body_len in [0usize, 1, 2, 3, 17, 18, 100, 1200] {
        let mut body = vec![0u8; body_len];
        g.fill(&mut body);
        let f = ControlFrame {
            ctype: 0x30,
            msg_no: 65_535,
            seg_index: 2,
            seg_total: 256,
            body: &body,
        };
        let e = f.encode().expect("encodes");
        assert_eq!(e.len() % 16, 0);
        assert!(is_control_frame(&e));
        assert_eq!(ControlFrame::parse(&e), Ok(f));
    }
    // An IP packet is never taken for a control frame.
    assert!(!is_control_frame(&[0x45, 0, 0, 20]));
    assert!(!is_control_frame(&[0x60, 0, 0, 0]));
    assert!(!is_control_frame(&[0x00, 0x4B, 0x35]));
}

#[test]
fn control_frame_refuses_every_bad_field() {
    let body = [9u8; 20];
    let f = ControlFrame {
        ctype: 1,
        msg_no: 0,
        seg_index: 0,
        seg_total: 1,
        body: &body,
    };
    let e = f.encode().expect("encodes");
    assert_eq!(e.len(), 48);
    assert_eq!(
        ControlFrame::parse(&e[..13]).unwrap_err(),
        WireError::Length
    );
    let mut x = e.clone();
    x[1] = 0x4C;
    assert_eq!(ControlFrame::parse(&x).unwrap_err(), WireError::Type);
    let mut x = e.clone();
    x[5] = 1;
    assert_eq!(ControlFrame::parse(&x).unwrap_err(), WireError::Reserved);
    // seg_total 0 and 257; seg_index equal to seg_total.
    let mut x = e.clone();
    x[10..12].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(ControlFrame::parse(&x).unwrap_err(), WireError::Value);
    let mut x = e.clone();
    x[10..12].copy_from_slice(&257u16.to_le_bytes());
    assert_eq!(ControlFrame::parse(&x).unwrap_err(), WireError::Value);
    let mut x = e.clone();
    x[8..10].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(ControlFrame::parse(&x).unwrap_err(), WireError::Value);
    // A length that runs past the plaintext.
    let mut x = e.clone();
    x[12..14].copy_from_slice(&35u16.to_le_bytes());
    assert_eq!(ControlFrame::parse(&x).unwrap_err(), WireError::Length);
    // A whole block of padding, or more, is not padding.
    let mut x = e.clone();
    x.extend_from_slice(&[0u8; 16]);
    assert_eq!(ControlFrame::parse(&x).unwrap_err(), WireError::Length);
    // Padding that is not zeros.
    let mut x = e.clone();
    let last = x.len() - 1;
    x[last] = 1;
    assert_eq!(ControlFrame::parse(&x).unwrap_err(), WireError::Reserved);
    // Out-of-range segment numbers are refused when encoding too.
    let bad = ControlFrame {
        ctype: 1,
        msg_no: 0,
        seg_index: 1,
        seg_total: 1,
        body: &body,
    };
    assert_eq!(bad.encode().unwrap_err(), WireError::Value);
    let bad = ControlFrame {
        ctype: 1,
        msg_no: 0,
        seg_index: 0,
        seg_total: 257,
        body: &body,
    };
    assert_eq!(bad.encode().unwrap_err(), WireError::Value);
}

#[test]
fn parsers_never_panic_on_arbitrary_bytes() {
    // Every length from 0 to 1500, with random content and with each packet type as
    // the first byte: a parser returns, it never panics or reads out of range.
    let mut g = Gen(13);
    for len in 0..=1500usize {
        let mut b = vec![0u8; len];
        g.fill(&mut b);
        for first in 0..=8u8 {
            if len > 0 {
                b[0] = first;
            }
            let _ = PacketType::of(&b);
            let _ = Init::parse(&b);
            let _ = Resp::parse(&b);
            let _ = Conf::parse(&b);
            let _ = CookieReply::parse(&b);
            let _ = CookieRequest::parse(&b);
            let _ = Fragment::parse(&b);
            let _ = Transport::parse(&b);
            let _ = ControlFrame::parse(&b);
            let _ = is_control_frame(&b);
        }
    }
}
