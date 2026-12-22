//! Targets 1 to 11: the parsers, on raw bytes. Besides not panicking, what parses must
//! say consistent things about itself, and what decodes must encode back to the same.

use k5p::control::ControlReassembly;
use k5p::join::normalize_code;
use k5p::pairkey::Frame;
use k5p::wire::{
    BISCUIT_PLAIN_LEN, BiscuitPlain, CONF_LEN, COOKIE_REPLY_LEN, COOKIE_REQUEST_LEN, Conf,
    ControlFrame, CookieReply, CookieRequest, Fragment, INIT_LEN, Init, PAYLOAD1_LEN, PAYLOAD2_LEN,
    PacketType, Payload1, Payload2, RESP_LEN, Resp, Suite, TAG_LEN, Transport, biscuit_no,
    fragment_range, is_control_frame, padded_len,
};

use crate::mutate::Shape;
use crate::{Target, corpus};

fn first(n: u8, len: usize) -> impl Fn(&[u8]) -> bool {
    move |b: &[u8]| b.len() == len && b[0] == n
}

fn init(d: &[u8]) {
    let _ = PacketType::of(d);
    let Ok(m) = Init::parse(d) else { return };
    assert_eq!(&m.as_bytes()[..], d);
    assert!(Suite::from_byte(m.suite().byte()).is_ok());
    assert_eq!(m.mac1_input().len() + 2 * TAG_LEN, INIT_LEN);
    assert_eq!(m.mac2_input().len() + TAG_LEN, INIT_LEN);
    let total = m.header().len()
        + 32
        + m.sealed_ek().len()
        + m.sealed_s().len()
        + m.sealed_payload1().len()
        + 2 * TAG_LEN;
    assert_eq!(total, INIT_LEN, "the fields of an INIT cover it exactly");
    let _ = (m.sender_index(), m.e_i(), m.mac1(), m.mac2());
}

fn resp(d: &[u8]) {
    let _ = PacketType::of(d);
    let Ok(m) = Resp::parse(d) else { return };
    assert_eq!(&m.as_bytes()[..], d);
    // mac1, then RESP's reserved mac2 (zeros).
    assert_eq!(m.mac1_input().len() + 2 * TAG_LEN, RESP_LEN);
    assert!(
        d[RESP_LEN - TAG_LEN..].iter().all(|b| *b == 0),
        "a RESP that parses has a zero mac2"
    );
    let total = m.header().len()
        + 32
        + m.sealed_ct().len()
        + m.sealed_payload2().len()
        + m.biscuit().len()
        + 2 * TAG_LEN;
    assert_eq!(total, RESP_LEN, "the fields of a RESP cover it exactly");
    let _ = (
        m.suite(),
        m.restricted(),
        m.sender_index(),
        m.receiver_index(),
        m.e_r(),
        m.mac1(),
    );
}

fn conf(d: &[u8]) {
    let _ = PacketType::of(d);
    let Ok(m) = Conf::parse(d) else { return };
    assert_eq!(&m.as_bytes()[..], d);
    assert_eq!(m.aad().len() + TAG_LEN, CONF_LEN);
    let biscuit = m.biscuit();
    let _ = (m.suite(), m.receiver_index(), biscuit_no(&biscuit), m.tag());
}

fn cookie_reply(d: &[u8]) {
    let _ = PacketType::of(d);
    let Ok(m) = CookieReply::parse(d) else { return };
    assert_eq!(d.len(), COOKIE_REPLY_LEN);
    let _ = (m.receiver_index(), m.nonce(), m.sealed_cookie());
}

fn cookie_request(d: &[u8]) {
    let _ = PacketType::of(d);
    let Ok(m) = CookieRequest::parse(d) else {
        return;
    };
    assert_eq!(d.len(), COOKIE_REQUEST_LEN);
    assert_eq!(m.mac1_input().len() + TAG_LEN, COOKIE_REQUEST_LEN);
    let _ = (m.sender_index(), m.mac1());
}

fn fragment(d: &[u8]) {
    let _ = PacketType::of(d);
    let Ok(f) = Fragment::parse(d) else { return };
    // What parses names a real piece of a real message.
    let range = fragment_range(f.of(), f.total(), f.index())
        .expect("a parsed fragment's position is valid");
    assert_eq!(
        range.len(),
        f.data().len(),
        "its data is exactly that piece"
    );
    assert!(range.end <= f.of().message_len());
    assert_eq!(f.fmac_input().len() + TAG_LEN, d.len());
    let _ = (f.frag_id(), f.msg_id(), f.fmac());
}

fn transport(d: &[u8]) {
    let _ = PacketType::of(d);
    if let Some(n) = d.first().copied() {
        let n = usize::from(n) * 17;
        let p = padded_len(n);
        assert!(p.is_multiple_of(16) && p >= n && p < n + 16);
    }
    let Ok(t) = Transport::parse(d) else { return };
    assert_eq!(t.aad, &d[..16]);
    assert_eq!(t.sealed, &d[16..]);
    assert_eq!(
        &t.header.encode()[..],
        t.aad,
        "a parsed header encodes to the bytes it came from"
    );
}

fn payloads(d: &[u8]) {
    if let Some(p) = d
        .get(..PAYLOAD1_LEN)
        .and_then(|s| <&[u8; PAYLOAD1_LEN]>::try_from(s).ok())
        && let Ok(v) = Payload1::decode(p)
    {
        let again = Payload1::decode(&v.encode())
            .expect("what was decoded encodes to something that decodes");
        assert_eq!(v, again);
    }
    if let Some(p) = d
        .get(..PAYLOAD2_LEN)
        .and_then(|s| <&[u8; PAYLOAD2_LEN]>::try_from(s).ok())
    {
        let offered = d.last().copied().unwrap_or(1);
        if let Ok(v) = Payload2::decode(p, offered) {
            assert!(
                v.lanes_agreed >= 1 && v.lanes_agreed <= offered,
                "lanes agreed are within what was offered"
            );
            assert_eq!(Payload2::decode(&v.encode(), offered), Ok(v));
        }
    }
    if let Some(p) = d
        .get(..BISCUIT_PLAIN_LEN)
        .and_then(|s| <&[u8; BISCUIT_PLAIN_LEN]>::try_from(s).ok())
        && let Ok(v) = BiscuitPlain::decode(p)
    {
        let e = v.encode();
        let again = BiscuitPlain::decode(&e).expect("a biscuit's plaintext decodes again");
        assert!(again.encode() == e);
    }
}

fn pair_key_frames(d: &[u8]) {
    let Some((&ctype, body)) = d.split_first() else {
        return;
    };
    let Ok(f) = Frame::decode(ctype, body) else {
        return;
    };
    assert_eq!(f.ctype(), ctype);
    assert_eq!(
        f.body(),
        body,
        "a decoded frame's body is the bytes it came from"
    );
}

fn control_frames(d: &[u8]) {
    // One frame.
    if let Ok(f) = ControlFrame::parse(d) {
        assert!(is_control_frame(d));
        assert!(f.seg_total >= 1 && f.seg_index < f.seg_total);
        let e = f.encode().expect("a parsed frame encodes");
        assert_eq!(ControlFrame::parse(&e), Ok(f), "and parses to itself");
    }
    // A run of frames into one reassembly: the input is cut into pieces by a length
    // byte before each (times 8, so that pieces can be long).
    let mut r = ControlReassembly::new();
    let mut rest = d;
    let mut now = 0u64;
    while let Some((&n, tail)) = rest.split_first() {
        let n = (usize::from(n) * 8).min(tail.len());
        let (piece, tail) = tail.split_at(n);
        rest = tail;
        now += u64::from(piece.first().copied().unwrap_or(0)) * 40;
        if let Ok(Some(m)) = r.add(piece, now) {
            assert!(m.body.len() <= k5p::control::MAX_MESSAGE_LEN);
        }
        assert!(
            r.unfinished().len() <= k5p::control::MAX_UNFINISHED,
            "at most 4 unfinished messages"
        );
    }
}

fn join_code(d: &[u8]) {
    let text = String::from_utf8_lossy(d);
    if let Some(code) = normalize_code(&text) {
        // A code that was accepted is accepted again as it was normalised, and is the same.
        let shown = String::from_utf8_lossy(&code).into_owned();
        assert_eq!(
            normalize_code(&shown),
            Some(code),
            "a normalised code is a fixed point"
        );
    }
}

const WHOLE: usize = 2048;

/// Targets 1 to 11.
pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "parse_init",
            what: "INIT: parse, and the fields cover the message exactly",
            run: init,
            seeds: || corpus::pick(INIT_LEN, first(0x01, INIT_LEN), vec![0x01; INIT_LEN]),
            shape: Shape {
                fields: &[
                    (0, 1),
                    (1, 1),
                    (2, 1),
                    (3, 1),
                    (4, 4),
                    (8, 32),
                    (INIT_LEN - 32, 16),
                    (INIT_LEN - 16, 16),
                ],
                lengths: &[INIT_LEN, INIT_LEN - 1, INIT_LEN + 1, 0, 16],
                max_len: WHOLE,
            },
            max_alloc: 0,
        },
        Target {
            name: "parse_resp",
            what: "RESP: parse, and the fields cover the message exactly",
            run: resp,
            seeds: || corpus::pick(RESP_LEN, first(0x02, RESP_LEN), vec![0x02; RESP_LEN]),
            shape: Shape {
                fields: &[
                    (0, 1),
                    (1, 1),
                    (2, 1),
                    (3, 1),
                    (4, 4),
                    (8, 4),
                    (12, 32),
                    (RESP_LEN - 16, 16),
                ],
                lengths: &[RESP_LEN, RESP_LEN - 1, RESP_LEN + 1, 0, 16],
                max_len: WHOLE,
            },
            max_alloc: 0,
        },
        Target {
            name: "parse_conf",
            what: "CONF: parse; the biscuit's number",
            run: conf,
            seeds: || corpus::pick(CONF_LEN, first(0x04, CONF_LEN), vec![0x04; CONF_LEN]),
            shape: Shape {
                fields: &[
                    (0, 1),
                    (1, 1),
                    (2, 2),
                    (4, 4),
                    (8, 8),
                    (16, 8),
                    (CONF_LEN - 16, 16),
                ],
                lengths: &[CONF_LEN, CONF_LEN - 1, CONF_LEN + 1, 0, 16],
                max_len: 512,
            },
            max_alloc: 0,
        },
        Target {
            name: "parse_cookie_reply",
            what: "cookie reply: parse",
            run: cookie_reply,
            seeds: || {
                corpus::pick(
                    COOKIE_REPLY_LEN,
                    first(0x03, COOKIE_REPLY_LEN),
                    vec![0x03; COOKIE_REPLY_LEN],
                )
            },
            shape: Shape {
                fields: &[(0, 1), (1, 1), (2, 2), (4, 4), (8, 24), (32, 32)],
                lengths: &[64, 63, 65, 0, 16],
                max_len: 256,
            },
            max_alloc: 0,
        },
        Target {
            name: "parse_cookie_request",
            what: "cookie request: parse",
            run: cookie_request,
            seeds: || {
                corpus::pick(
                    COOKIE_REQUEST_LEN,
                    first(0x07, COOKIE_REQUEST_LEN),
                    vec![0x07; COOKIE_REQUEST_LEN],
                )
            },
            shape: Shape {
                fields: &[(0, 1), (1, 1), (2, 2), (4, 4), (8, 40), (48, 16)],
                lengths: &[64, 63, 65, 0, 16],
                max_len: 256,
            },
            max_alloc: 0,
        },
        Target {
            name: "parse_fragment",
            what: "handshake fragment: parse; its position names exactly its data",
            run: fragment,
            seeds: || corpus::pick(28, |b| b[0] == 0x05, vec![0x05; 712]),
            shape: Shape {
                fields: &[(0, 1), (1, 1), (2, 1), (3, 1), (4, 4), (8, 4)],
                lengths: &[12, 28, 362, 363, 712, 713, 478, 479, 698, 699],
                max_len: WHOLE,
            },
            max_alloc: 0,
        },
        Target {
            name: "parse_transport",
            what: "transport packet: parse; the header encodes back to its bytes; padding",
            run: transport,
            seeds: || corpus::pick(32, |b| b[0] == 0x06, vec![0x06; 32]),
            shape: Shape {
                fields: &[(0, 1), (1, 1), (2, 1), (3, 1), (4, 4), (8, 8)],
                lengths: &[16, 31, 32, 33, 48, 0],
                max_len: WHOLE,
            },
            max_alloc: 0,
        },
        Target {
            name: "parse_payloads",
            what: "payload 1, payload 2 and the biscuit's plaintext: decode and encode agree",
            run: payloads,
            seeds: || {
                corpus::pick(
                    PAYLOAD2_LEN,
                    |b| [PAYLOAD1_LEN, PAYLOAD2_LEN, BISCUIT_PLAIN_LEN].contains(&b.len()),
                    vec![0x01; BISCUIT_PLAIN_LEN],
                )
            },
            shape: Shape {
                fields: &[(0, 8), (8, 8), (16, 8), (24, 1), (25, 1), (26, 8), (34, 30)],
                lengths: &[
                    PAYLOAD1_LEN,
                    PAYLOAD2_LEN,
                    BISCUIT_PLAIN_LEN,
                    PAYLOAD2_LEN + 1,
                ],
                max_len: 256,
            },
            max_alloc: 0,
        },
        Target {
            name: "parse_pair_key_frames",
            what: "PK1, PK2, PK3, PK_REQ, PK_ACK: decode; the body is the bytes it came from",
            run: pair_key_frames,
            seeds: || {
                let mut v = vec![vec![0x04], vec![0x05; 9], vec![0x03; 41]];
                v.push([&[0x01u8][..], &[0x11; 8 + 1088]].concat());
                v.push([&[0x02u8][..], &[0x22; 8 + 1088 + 32]].concat());
                v
            },
            shape: Shape {
                fields: &[(0, 1), (1, 8)],
                lengths: &[1, 9, 41, 1097, 1129, 1096, 1130, 0],
                max_len: 1400,
            },
            max_alloc: 8 * 1024,
        },
        Target {
            name: "parse_control_frames",
            what: "control frames: parse and encode agree; segments into a reassembly, at most 4 unfinished",
            run: control_frames,
            seeds: || {
                let frame = |ctype: u8, msg: u16, index: u16, total: u16, body: &[u8]| {
                    ControlFrame {
                        ctype,
                        msg_no: msg,
                        seg_index: index,
                        seg_total: total,
                        body,
                    }
                    .encode()
                    .expect("a frame")
                };
                let one = frame(0x10, 0, 0, 1, b"head");
                let mut run = Vec::new();
                for (i, body) in [
                    &b"first part of a "[..],
                    &b"message in three"[..],
                    &b" parts"[..],
                ]
                .iter()
                .enumerate()
                {
                    let f = frame(0x12, 7, i as u16, 3, body);
                    run.push(f.len().div_ceil(8) as u8);
                    run.extend_from_slice(&f);
                    run.resize(run.len() + (f.len().div_ceil(8) * 8 - f.len()), 0);
                }
                vec![one, run]
            },
            shape: Shape {
                fields: &[(0, 4), (4, 1), (5, 1), (6, 2), (8, 2), (10, 2), (12, 2)],
                lengths: &[14, 13, 15, 0, 30],
                max_len: 4096,
            },
            max_alloc: 2 * 1024 * 1024,
        },
        Target {
            name: "parse_join_code",
            what: "the join code as typed: a normalised code is a fixed point",
            run: join_code,
            seeds: || {
                vec![
                    b"ABCD-EFGH-JKMN-PQRS-TVWX".to_vec(),
                    b"abcdefghjkmnpqrstvwx".to_vec(),
                    b"0O1Il-".to_vec(),
                ]
            },
            shape: Shape {
                fields: &[(0, 1), (4, 1), (19, 1)],
                lengths: &[20, 24, 19, 21, 0, 64],
                max_len: 128,
            },
            max_alloc: 4 * 1024,
        },
    ]
}
