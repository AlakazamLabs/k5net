//! The control frames (§8.1, §9.2): each frame's body encodes and decodes to the same
//! bytes, every length and code the table fixes is held to, and each frame travels only
//! on the kinds of session the table allows.

mod common;

use common::vector;
use k5control::file;
use k5control::frames::{
    Frame, INVITE_APPROVED_LEN, J_HELLO_LEN, MAX_PASS, MIN_PASS, Session, carried_on,
};
use k5control::state::Malformed;

/// One of every frame, with bodies of the right lengths.
fn one_of_each() -> Vec<Frame> {
    let bytes = |n: usize, fill: u8| vec![fill; n];
    // An objection is 3,539 bytes since version 2 (control draft 65).
    let mut objection = bytes(3539, 0x33);
    objection[0] = 0x14;
    let mut veto = bytes(198, 0x44);
    veto[0] = 0x17;
    vec![
        Frame::Head {
            epoch: 7,
            head: [1; 32],
            reroot: [2; 32],
            est: 1_000,
            top: 990,
            frozen: true,
        },
        Frame::GetEntries {
            from_epoch: 3,
            count: 64,
            want: [0; 32],
        },
        Frame::Entry(bytes(6_895, 5)),
        Frame::EntryBig {
            entry_id: [6; 32],
            length: 221_016,
        },
        Frame::GetPart {
            entry_id: [6; 32],
            offset: 65_536,
        },
        Frame::EntryPart {
            entry_id: [6; 32],
            offset: 196_608,
            data: bytes(24_408, 7),
        },
        Frame::InviteResult {
            invite_id: [8; 8],
            code: 8,
        },
        Frame::InviteEnd { invite_id: [8; 8] },
        Frame::InviteSign(bytes(INVITE_APPROVED_LEN, 9)),
        Frame::InviteSigned {
            invite_id: [8; 8],
            code: 0,
            invite: Some(bytes(3_607, 9)),
        },
        Frame::InviteSigned {
            invite_id: [8; 8],
            code: 4,
            invite: None,
        },
        Frame::Heartbeat(bytes(3_459, 10)),
        Frame::ForkProof(bytes(6_895, 11), bytes(6_910, 12)),
        Frame::Suspension(bytes(165, 13)),
        Frame::Suspension(bytes(263, 13)),
        Frame::Pass(bytes(MIN_PASS, 14)),
        Frame::Pass(bytes(MAX_PASS, 14)),
        Frame::Submit(bytes(3_486, 15)),
        Frame::SubmitResult {
            entry_id: [16; 32],
            code: 9,
        },
        Frame::Invite {
            invite: bytes(3_607, 17),
            join_psk: [18; 32],
        },
        Frame::Objection(objection),
        Frame::Veto(veto),
        Frame::GetHeld { nonce: [40; 8] },
        Frame::HeldEnd {
            nonce: [40; 8],
            base: [41; 32],
            vetoes: vec![[42; 34], [43; 34]],
            objected: vec![[44; 34]],
            held: vec![[45; 32], [46; 32], [47; 32]],
        },
        Frame::JoinWaiting {
            invite_id: [8; 8],
            hello: bytes(J_HELLO_LEN, 19),
            addr: [20; 16],
            port: 40_000,
        },
        Frame::JoinNonce {
            invite_id: [8; 8],
            n_a: [21; 32],
            head: [1; 32],
        },
        Frame::JoinReveal {
            invite_id: [8; 8],
            n_j: [22; 32],
        },
        Frame::JoinDecision {
            invite_id: [8; 8],
            yes: true,
        },
        Frame::TimeAsk,
        Frame::TimeReport {
            heartbeat: bytes(3_459, 10),
            est: 1_200,
        },
        Frame::JHello(bytes(J_HELLO_LEN, 19)),
        Frame::JNonce {
            n_a: [21; 32],
            head: [1; 32],
            name: [23; 32],
            role: 2,
            v4: [198, 18, 0, 9],
            v6: [24; 16],
            hub: bytes(3_249, 25),
        },
        Frame::JReveal([22; 32]),
        Frame::JDone(9),
        Frame::JRefused(4),
    ]
}

#[test]
fn every_frame_encodes_and_decodes_to_the_same_bytes() {
    let mut seen = std::collections::BTreeSet::new();
    for frame in one_of_each() {
        let (ctype, body) = frame.encode();
        assert_eq!(ctype, frame.ctype());
        assert!(Frame::known(ctype));
        seen.insert(ctype);
        let back = Frame::decode(ctype, &body).unwrap_or_else(|e| panic!("{ctype:#x}: {e:?}"));
        assert_eq!(back, frame, "{ctype:#x}");
        assert_eq!(back.encode().1, body, "{ctype:#x}: the same bytes back");
        // One byte more, and one byte fewer, is not that frame (where the body has a
        // fixed length; an entry, a submission and a part are as long as they are).
        if !matches!(ctype, 0x12 | 0x17 | 0x27) || matches!(frame, Frame::GetPart { .. }) {
            let mut longer = body.clone();
            longer.push(0);
            assert!(
                Frame::decode(ctype, &longer).is_err(),
                "{ctype:#x}: a byte more"
            );
        }
        if !body.is_empty()
            && !matches!(ctype, 0x12 | 0x17)
            && !matches!(frame, Frame::EntryPart { .. })
        {
            assert!(
                Frame::decode(ctype, &body[..body.len() - 1]).is_err(),
                "{ctype:#x}: a byte fewer"
            );
        }
    }
    // Every ctype of the table, 0x10 to 0x2C, has a frame here.
    assert_eq!(
        seen.into_iter().collect::<Vec<u8>>(),
        (0x10..=0x2C).collect::<Vec<u8>>()
    );
    assert!(!Frame::known(0x0F) && !Frame::known(0x2D) && !Frame::known(0x30));
    assert_eq!(Frame::decode(0x30, &[]), Err(Malformed::Type));
}

#[test]
fn the_limits_and_codes_the_table_fixes() {
    let decode = |frame: &Frame, change: &dyn Fn(&mut Vec<u8>)| {
        let (ctype, mut body) = frame.encode();
        change(&mut body);
        Frame::decode(ctype, &body)
    };
    // GET_ENTRIES: at most 64.
    let get = Frame::GetEntries {
        from_epoch: 0,
        count: 64,
        want: [0; 32],
    };
    assert_eq!(decode(&get, &|b| b[8] = 65), Err(Malformed::Count));
    // ENTRY: at most 196,608 bytes, and not empty. ENTRY_BIG: above that, to 16,777,216.
    assert!(Frame::decode(0x12, &vec![1; 196_608]).is_ok());
    assert_eq!(
        Frame::decode(0x12, &vec![1; 196_609]),
        Err(Malformed::Trailing)
    );
    assert_eq!(Frame::decode(0x12, &[]), Err(Malformed::Short));
    for (length, ok) in [
        (196_608u32, false),
        (196_609, true),
        (16_777_216, true),
        (16_777_217, false),
    ] {
        let big = Frame::EntryBig {
            entry_id: [6; 32],
            length: 300_000,
        };
        let got = decode(&big, &|b| b[32..36].copy_from_slice(&length.to_le_bytes()));
        assert_eq!(got.is_ok(), ok, "ENTRY_BIG of {length}");
    }
    // A part: an offset that is a multiple of 32,768; 1 to 32,768 bytes of data.
    let ask = Frame::GetPart {
        entry_id: [6; 32],
        offset: 32_768,
    };
    assert_eq!(decode(&ask, &|b| b[33] = 1), Err(Malformed::Count));
    assert_eq!(decode(&ask, &|b| b[0] = 2), Err(Malformed::Type));
    let part = |n: usize| {
        let mut body = vec![1];
        body.extend_from_slice(&[6; 32]);
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend(std::iter::repeat_n(7u8, n));
        Frame::decode(0x27, &body)
    };
    assert_eq!(part(0), Err(Malformed::Short));
    assert!(part(1).is_ok() && part(32_768).is_ok());
    assert_eq!(part(32_769), Err(Malformed::Trailing));
    // The code of a result (control draft 67, §8.1): one the row does not list, or
    // lists as reserved, is a refusal and not a malformed frame, in each of the four
    // results. A flag is still 0 or 1.
    for code in [0u8, 4, 5, 6, 7, 9, 10, 255] {
        let mut body = vec![0u8; 33];
        body[32] = code;
        assert_eq!(
            Frame::decode(0x18, &body),
            Ok(Frame::SubmitResult {
                entry_id: [0; 32],
                code
            }),
            "SUBMIT_RESULT {code}"
        );
    }
    for code in [0u8, 8, 9, 255] {
        assert_eq!(
            Frame::decode(0x28, &[0, 0, 0, 0, 0, 0, 0, 0, code]),
            Ok(Frame::InviteResult {
                invite_id: [0; 8],
                code
            }),
            "INVITE_RESULT {code}"
        );
    }
    for code in [1u8, 6, 7, 255] {
        assert_eq!(
            Frame::decode(0x2A, &[0, 0, 0, 0, 0, 0, 0, 0, code]),
            Ok(Frame::InviteSigned {
                invite_id: [0; 8],
                code,
                invite: None
            }),
            "INVITE_SIGNED {code}"
        );
    }
    // An unlisted code with more bytes after it is malformed all the same.
    let mut unlisted_with_invite = vec![0u8; 9 + 3_607];
    unlisted_with_invite[8] = 7;
    assert_eq!(
        Frame::decode(0x2A, &unlisted_with_invite),
        Err(Malformed::Trailing)
    );
    // INVITE_SIGNED: the invite is there for code 0 and only for code 0.
    assert!(
        Frame::decode(0x2A, &[0; 9]).is_err(),
        "code 0 without the invite"
    );
    let mut refused_with_invite = vec![0u8; 9 + 3_607];
    refused_with_invite[8] = 3;
    assert_eq!(
        Frame::decode(0x2A, &refused_with_invite),
        Err(Malformed::Trailing)
    );
    for code in [0u8, 1, 4, 5, 255] {
        assert_eq!(Frame::decode(0x24, &[code]), Ok(Frame::JRefused(code)));
    }
    assert!(Frame::decode(0x24, &[]).is_err() && Frame::decode(0x24, &[1, 0]).is_err());
    assert_eq!(
        Frame::decode(0x1E, &[0, 0, 0, 0, 0, 0, 0, 0, 2]),
        Err(Malformed::Reserved)
    );
    let mut head = Frame::Head {
        epoch: 0,
        head: [0; 32],
        reroot: [0; 32],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    *head.last_mut().expect("a byte") = 2;
    assert_eq!(Frame::decode(0x10, &head), Err(Malformed::Reserved));
    // OBJECTION carries an objection or a veto, told apart by the first byte.
    assert_eq!(Frame::decode(0x1A, &[0x99; 198]), Err(Malformed::Type));
    // A notice is 165 or 263 bytes; a pass has 1 to 32 targets.
    assert!(Frame::decode(0x15, &[0; 200]).is_err());
    assert!(Frame::decode(0x16, &vec![0; MIN_PASS + 8]).is_err());
    assert!(Frame::decode(0x16, &vec![0; MIN_PASS + 16]).is_ok());
}

#[test]
fn get_held_carries_a_nonce_and_held_end_names_what_the_answer_carried() {
    // Control draft 59, §8.1: `GET_HELD` is `nonce[8]`; with no nonce it is malformed.
    assert!(Frame::decode(0x25, &[]).is_err());
    assert!(Frame::decode(0x25, &[0; 7]).is_err());
    assert!(Frame::decode(0x25, &[0; 9]).is_err());
    assert_eq!(
        Frame::decode(0x25, &[7; 8]),
        Ok(Frame::GetHeld { nonce: [7; 8] })
    );
    // `HELD_END`: nonce, base, then three counted lists. The empty one is 43 bytes.
    let empty = Frame::HeldEnd {
        nonce: [1; 8],
        base: [2; 32],
        vetoes: Vec::new(),
        objected: Vec::new(),
        held: Vec::new(),
    };
    let (ctype, body) = empty.encode();
    assert_eq!((ctype, body.len()), (0x2B, 8 + 32 + 3));
    assert_eq!(Frame::decode(0x2B, &body), Ok(empty));
    // The largest: 6 key records vetoed, 6 objected and 6 ids: 643 bytes.
    let full = Frame::HeldEnd {
        nonce: [1; 8],
        base: [2; 32],
        vetoes: vec![[3; 34]; 6],
        objected: vec![[4; 34]; 6],
        held: vec![[5; 32]; 6],
    };
    let (_, body) = full.encode();
    assert_eq!(body.len(), 8 + 32 + 3 + 6 * 34 + 6 * 34 + 6 * 32);
    assert_eq!(body.len(), 643);
    assert_eq!(Frame::decode(0x2B, &body), Ok(full));
    // A count above its limit, bytes left over, or a list cut short: malformed.
    let with = |vetoes: usize, objected: usize, held: usize, extra: usize| {
        let mut body = vec![0u8; 40];
        body.push(vetoes as u8);
        body.extend(vec![0u8; vetoes * 34]);
        body.push(objected as u8);
        body.extend(vec![0u8; objected * 34]);
        body.push(held as u8);
        body.extend(vec![0u8; held * 32]);
        body.extend(vec![0u8; extra]);
        body
    };
    assert!(Frame::decode(0x2B, &with(6, 6, 6, 0)).is_ok());
    assert!(Frame::decode(0x2B, &with(7, 0, 0, 0)).is_err());
    // Seven objected keys (to draft 64 this list held up to 64 entry_ids).
    assert!(Frame::decode(0x2B, &with(0, 7, 0, 0)).is_err());
    assert!(Frame::decode(0x2B, &with(0, 64, 0, 0)).is_err());
    assert!(Frame::decode(0x2B, &with(0, 0, 7, 0)).is_err());
    assert!(Frame::decode(0x2B, &with(1, 1, 1, 1)).is_err());
    let mut short = with(1, 1, 1, 0);
    short.pop();
    assert!(Frame::decode(0x2B, &short).is_err());
}

#[test]
fn which_session_may_carry_which_frame() {
    use Session::*;
    let roster = [
        0x10u8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x1A, 0x25, 0x26, 0x27, 0x2B,
    ];
    for ctype in 0x10u8..=0x2C {
        let joiner = (0x20..=0x24).contains(&ctype);
        // A member session carries everything but the joiner's range.
        assert_eq!(
            carried_on(ctype, Normal),
            !joiner,
            "{ctype:#x} on a member session"
        );
        // Restricted and control-only: the roster frames, which authenticate
        // themselves; and a pass on a control-only session, not on a restricted one.
        assert_eq!(
            carried_on(ctype, Restricted),
            roster.contains(&ctype),
            "{ctype:#x} restricted"
        );
        assert_eq!(
            carried_on(ctype, ControlOnly),
            roster.contains(&ctype) || ctype == 0x16,
            "{ctype:#x} control-only"
        );
        // A join session: the joiner's frames; after J_DONE the five a new member
        // needs to catch up as well.
        assert_eq!(
            carried_on(ctype, Join),
            joiner,
            "{ctype:#x} on a join session"
        );
        let catch_up = [0x11u8, 0x12, 0x13, 0x26, 0x27];
        assert_eq!(
            carried_on(ctype, JoinDone),
            joiner || catch_up.contains(&ctype),
            "{ctype:#x} after J_DONE"
        );
        // The suspended member's door (§7): OBJECTION, SUSPENSION, GET_HELD and
        // GET_PART in; the notice, HEAD, the answer to GET_HELD and the parts out.
        let door = [0x10u8, 0x12, 0x15, 0x1A, 0x25, 0x26, 0x27, 0x2B];
        assert_eq!(
            carried_on(ctype, Door),
            door.contains(&ctype),
            "{ctype:#x} at the door"
        );
    }
    // Nothing of another range on any of them.
    for session in [Normal, Restricted, ControlOnly, Join, JoinDone, Door] {
        assert!(
            !carried_on(0x01, session) && !carried_on(0x30, session) && !carried_on(0x2D, session)
        );
    }
}

#[test]
fn cv11_f4_is_an_entry_big_and_its_seven_parts_as_frames() {
    // The reference's file of its large re-root: each message's ctype and body is a
    // frame of this module, and the parts join to the entry the first announces.
    let cv11 = vector("tier1/cv11");
    let f4 = cv11
        .get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == "f4")
        .expect("f4");
    let messages = file::read(&f4.get("file").bytes()).expect("the file reads");
    let frames: Vec<Frame> = messages
        .iter()
        .map(|m| Frame::decode(m.ctype, &m.body).expect("a frame"))
        .collect();
    let Frame::EntryBig { entry_id, length } = frames[0] else {
        panic!("the first message is ENTRY_BIG");
    };
    // A number written here, not read from the vector: CV11's re-root was 221,016
    // bytes at draft 45, and draft 46 adds one byte to a re-root's change (`n_vetoes`).
    assert_eq!(length, 221_017);
    let mut joined = Vec::new();
    for (n, frame) in frames[1..].iter().enumerate() {
        let Frame::EntryPart {
            entry_id: of,
            offset,
            data,
        } = frame
        else {
            panic!("message {} is a part", n + 1);
        };
        assert_eq!((*of, *offset as usize), (entry_id, joined.len()));
        joined.extend_from_slice(data);
    }
    // (The same written number: the parts joined are the whole entry.)
    assert_eq!((frames.len(), joined.len()), (8, 221_017));
    for (message, frame) in messages.iter().zip(&frames) {
        assert_eq!(frame.encode(), (message.ctype, message.body.clone()));
    }
}
