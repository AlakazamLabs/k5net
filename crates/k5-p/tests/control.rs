//! Control messages cut into segments and joined (`spec/k5p-v1.md` §8.1): V11 byte for
//! byte, N32, and the container's limits.

mod common;

use common::{Json, observed_negative, same, vector};
use k5p::control::*;
use k5p::keys::SessionSecrets;
use k5p::session::{Kind, Role, Session, SessionParams, What};
use k5p::wire::{CONTROL_MARKER, Class, ControlFrame, Suite, WireError};
use k5p_crypto::{RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;

fn body_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// The two ends of V1's restricted session, from the vector's own secrets.
fn v1_session(v1: &Json) -> (Session, Session) {
    let session = v1.get("session");
    let make = |role| {
        let secrets = SessionSecrets {
            c_i2r: Zeroizing::new(session.get("c_i2r").array()),
            c_r2i: Zeroizing::new(session.get("c_r2i").array()),
            exporter: Zeroizing::new(session.get("exporter").array()),
        };
        let index_i = u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D]);
        let index_r = u32::from_le_bytes([0x0E, 0x0F, 0x10, 0x11]);
        let (local, remote) = match role {
            Role::Initiator => (index_i, index_r),
            Role::Responder => (index_r, index_i),
        };
        let suite = if v1.get("suite").number() == 1 {
            Suite::AesGcm
        } else {
            Suite::ChaChaPoly
        };
        Session::new(
            &P,
            SessionParams::new(suite, role, Kind::Restricted, local, remote, secrets, 0)
                .with_lanes(2),
        )
        .expect("a session")
    };
    (make(Role::Initiator), make(Role::Responder))
}

#[test]
fn v11_a_control_message_in_three_segments() {
    let v1 = vector("v01-restricted");
    let file = vector("v11-control-segments");
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        let body = body_of(2_500);
        same("the body", &body, v.get("body"));
        // Cut: 1,000, 1,000 and 500 bytes; message number 0.
        let mut sender = ControlSender::new();
        let frames = sender.cut(0x10, &body, 1_000).expect("cut");
        let want = v
            .get("frames (each shown before zero padding to 16)")
            .list();
        let padded = v.get("plaintext lengths after padding (§6)").list();
        assert_eq!(frames.len(), want.len());
        // The vector records each frame before its padding; mine are padded, ready to
        // seal. The sealed packets below are compared whole.
        for (i, (got, want)) in frames.iter().zip(want).enumerate() {
            let unpadded = want.bytes();
            same(&format!("frame {i}"), &got[..unpadded.len()], want);
            let padding = &got[unpadded.len()..];
            assert!(padding.len() < 16 && padding.iter().all(|b| *b == 0));
            assert_eq!(got.len() as u64, padded[i].number());
        }
        // Sealed on V1's restricted session, initiator to responder, lane 0, counters
        // 1, 2 and 3; opened at the other end; joined.
        let (mut tx, mut rx) = v1_session(v1.get(&format!("suite {n}")));
        let mut joiner = ControlReassembly::new();
        let mut joined = None;
        let packets = v.get("packets").list();
        for (i, frame) in frames.iter().enumerate() {
            let packet = tx
                .seal(&P, Class::Ip, false, 0, frame, 0)
                .expect("a restricted session carries control frames");
            same(&format!("packet {i}"), &packet, &packets[i]);
            let got = rx.open(&P, &packet, 0).expect("opens");
            assert_eq!(got.what, What::Control);
            assert!(
                joined.is_none(),
                "nothing is complete before the last segment"
            );
            joined = joiner.add(&got.plaintext, 0).expect("a good segment");
        }
        let message = joined.expect("the third segment completes it");
        assert_eq!(u64::from(message.ctype), v.get("joined ctype").number());
        assert_eq!(message.msg_no, 0);
        assert_eq!(message.body, body);
        assert!(joiner.unfinished().is_empty());
        // The next message is number 1.
        let next = sender.cut(0x10, b"x", 1_000).expect("cut");
        assert_eq!(ControlFrame::parse(&next[0]).expect("parses").msg_no, 1);
    }
}

fn segment(ctype: u8, msg_no: u16, index: u16, total: u16, body: &[u8]) -> Vec<u8> {
    ControlFrame {
        ctype,
        msg_no,
        seg_index: index,
        seg_total: total,
        body,
    }
    .encode()
    .expect("encodes")
}

#[test]
fn n32_bad_segments_are_dropped_and_a_fifth_unfinished_message_erases_the_oldest() {
    let mut joiner = ControlReassembly::new();
    // The case is words only: both bad frames are dropped by §8.1's format rules, and
    // the fifth unfinished message erases message 0.
    let o = observed_negative("N32");
    assert_eq!(o.get("seg_index 3 of 3").text(), "8.1");
    assert_eq!(o.get("16 bytes of padding").text(), "8.1");
    assert_eq!(o.get("fifth_unfinished").text(), "message 0 erased");
    // seg_index 3 of 3: the encoder refuses to make one, so write the header by hand.
    let mut bad = segment(0x10, 9, 2, 3, &[1; 10]);
    bad[8] = 3;
    assert_eq!(
        joiner.add(&bad, 0).err(),
        Some(SegmentDrop::Wire(WireError::Value))
    );
    // A frame followed by 16 zero bytes.
    let mut padded = segment(0x10, 9, 0, 3, &[1; 10]);
    padded.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        joiner.add(&padded, 0).err(),
        Some(SegmentDrop::Wire(WireError::Length))
    );
    // A non-zero byte in the padding.
    let mut dirty = segment(0x10, 9, 0, 3, &[1; 10]);
    let last = dirty.len() - 1;
    dirty[last] = 1;
    assert_eq!(
        joiner.add(&dirty, 0).err(),
        Some(SegmentDrop::Wire(WireError::Reserved))
    );
    assert!(
        joiner.unfinished().is_empty(),
        "none of them opened a message"
    );
    // Four unfinished messages, 0 to 3; a fifth erases message 0.
    for msg_no in 0..4u16 {
        assert_eq!(
            joiner.add(&segment(0x10, msg_no, 0, 2, &[7; 8]), u64::from(msg_no)),
            Ok(None)
        );
    }
    assert_eq!(joiner.unfinished(), vec![0, 1, 2, 3]);
    assert_eq!(joiner.add(&segment(0x10, 4, 0, 2, &[7; 8]), 10), Ok(None));
    assert_eq!(
        joiner.unfinished(),
        vec![1, 2, 3, 4],
        "message 0 erased; the new one kept"
    );
    // Message 0's second half now starts a message of its own and completes nothing.
    assert_eq!(joiner.add(&segment(0x10, 0, 1, 2, &[8; 8]), 11), Ok(None));
    assert_eq!(joiner.unfinished(), vec![2, 3, 4, 0]);
    // Message 4 still completes.
    let done = joiner
        .add(&segment(0x10, 4, 1, 2, &[8; 8]), 12)
        .expect("ok")
        .expect("complete");
    assert_eq!(done.body, [[7u8; 8], [8u8; 8]].concat());
}

#[test]
fn segments_join_in_any_order_and_a_repeat_changes_nothing() {
    let body = body_of(2_500);
    let frames = ControlSender::new().cut(0x21, &body, 1_000).expect("cut");
    let mut joiner = ControlReassembly::new();
    assert_eq!(joiner.add(&frames[2], 0), Ok(None));
    assert_eq!(joiner.add(&frames[0], 0), Ok(None));
    assert_eq!(joiner.add(&frames[0], 0), Ok(None), "a repeat");
    let done = joiner.add(&frames[1], 0).expect("ok").expect("complete");
    assert_eq!((done.ctype, done.body), (0x21, body));
    // One segment is a whole message and holds nothing.
    let single = ControlSender::new()
        .cut(0x10, b"hello", 1_000)
        .expect("cut");
    assert_eq!(single.len(), 1);
    assert_eq!(
        joiner
            .add(&single[0], 0)
            .expect("ok")
            .expect("complete")
            .body,
        b"hello"
    );
    // An empty body is one empty segment.
    let empty = ControlSender::new().cut(0x10, b"", 1_000).expect("cut");
    assert_eq!(
        joiner
            .add(&empty[0], 0)
            .expect("ok")
            .expect("complete")
            .body,
        b""
    );
    assert!(joiner.unfinished().is_empty());
}

#[test]
fn the_receiver_requires_equal_segments_and_a_last_one_no_longer() {
    // Another length before the last.
    let mut joiner = ControlReassembly::new();
    assert_eq!(joiner.add(&segment(0x10, 0, 0, 3, &[1; 100]), 0), Ok(None));
    assert_eq!(
        joiner.add(&segment(0x10, 0, 1, 3, &[1; 99]), 0).err(),
        Some(SegmentDrop::Mismatch)
    );
    // A last segment longer than the others, whichever arrives first.
    assert_eq!(
        joiner.add(&segment(0x10, 0, 2, 3, &[1; 101]), 0).err(),
        Some(SegmentDrop::Mismatch)
    );
    let mut joiner = ControlReassembly::new();
    assert_eq!(joiner.add(&segment(0x10, 0, 2, 3, &[1; 101]), 0), Ok(None));
    assert_eq!(
        joiner.add(&segment(0x10, 0, 0, 3, &[1; 100]), 0).err(),
        Some(SegmentDrop::Mismatch)
    );
    // Another ctype or seg_total under the same number.
    let mut joiner = ControlReassembly::new();
    assert_eq!(joiner.add(&segment(0x10, 0, 0, 3, &[1; 100]), 0), Ok(None));
    assert_eq!(
        joiner.add(&segment(0x11, 0, 1, 3, &[1; 100]), 0).err(),
        Some(SegmentDrop::Mismatch)
    );
    assert_eq!(
        joiner.add(&segment(0x10, 0, 1, 4, &[1; 100]), 0).err(),
        Some(SegmentDrop::Mismatch)
    );
    // The good segments still complete it.
    assert_eq!(joiner.add(&segment(0x10, 0, 1, 3, &[2; 100]), 0), Ok(None));
    assert!(
        joiner
            .add(&segment(0x10, 0, 2, 3, &[3; 5]), 0)
            .expect("ok")
            .is_some()
    );
}

#[test]
fn an_unfinished_message_is_held_five_seconds_and_256_kb_is_the_most() {
    let mut joiner = ControlReassembly::new();
    assert_eq!(joiner.add(&segment(0x10, 0, 0, 2, &[1; 8]), 0), Ok(None));
    assert_eq!(
        joiner.add(&segment(0x10, 1, 0, 2, &[1; 8]), 4_999),
        Ok(None)
    );
    assert_eq!(joiner.unfinished(), vec![0, 1]);
    // At 5,000 ms message 0 is gone: its second half starts anew.
    assert_eq!(
        joiner.add(&segment(0x10, 0, 1, 2, &[2; 8]), 5_000),
        Ok(None)
    );
    assert_eq!(joiner.unfinished(), vec![1, 0]);
    // 256 KB exactly is cut and joined; one byte more is refused by the sender, and a
    // receiver refuses segments that would add up to more.
    let big = body_of(MAX_MESSAGE_LEN);
    let frames = ControlSender::new().cut(0x20, &big, 1_024).expect("cut");
    assert_eq!(frames.len(), 256);
    let mut joiner = ControlReassembly::new();
    let mut done = None;
    for f in &frames {
        done = joiner.add(f, 0).expect("ok");
    }
    assert_eq!(done.expect("complete").body, big);
    assert_eq!(
        ControlSender::new()
            .cut(0x20, &body_of(MAX_MESSAGE_LEN + 1), 2_000)
            .err(),
        Some(CutError::TooLong)
    );
    assert_eq!(
        ControlSender::new().cut(0x20, &body_of(2_561), 10).err(),
        Some(CutError::TooLong),
        "257 segments"
    );
    assert_eq!(
        ControlSender::new().cut(0x20, b"x", 0).err(),
        Some(CutError::SegmentSize)
    );
    let mut joiner = ControlReassembly::new();
    assert_eq!(
        joiner.add(&segment(0x20, 0, 0, 256, &[0; 1_029]), 0).err(),
        Some(SegmentDrop::TooLong)
    );
}

#[test]
fn the_marker_is_what_the_frames_begin_with() {
    let frames = ControlSender::new().cut(0x10, b"abc", 100).expect("cut");
    assert_eq!(frames[0][..4], CONTROL_MARKER);
    assert_eq!(frames[0].len() % 16, 0);
}
