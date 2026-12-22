//! The pair key (`spec/k5p-v1.md` §8): the derivations and the frames, against V8 and
//! V15 byte for byte.

mod common;

use common::{Json, same, vector};
use k5p::control::{ControlReassembly, ControlSender};
use k5p::keys::SessionSecrets;
use k5p::pairkey::*;
use k5p::session::{Kind, Role, Session, SessionParams, What};
use k5p::wire::{Class, Suite, WireError};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;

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
fn v8_the_exchange_its_keys_and_its_frames() {
    let v1 = vector("v01-restricted");
    let file = vector("v08-pair-key");
    let ids = v1.get("identities");
    // §10: the initiator's static KEM seed is 06…, the responder's 07….
    let kem_i = P.kem_keygen(&[0x06; 64]);
    let kem_r = P.kem_keygen(&[0x07; 64]);
    same(
        "the initiator's ekS",
        &kem_i.ek,
        ids.get("initiator").get("ekS"),
    );
    same(
        "the responder's ekS",
        &kem_r.ek,
        ids.get("responder").get("ekS"),
    );
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        // The refresher is the machine with the smaller peer_id: V1's responder.
        assert_eq!(v.get("refresher (R) is").text(), "the V1 responder");
        let peer_id_r: [u8; 16] = v.get("peer_id_R").array();
        let peer_id_o: [u8; 16] = v.get("peer_id_O").array();
        assert_eq!(peer_id_r, ids.get("responder").get("peer_id").array::<16>());
        assert_eq!(peer_id_o, ids.get("initiator").get("peer_id").array::<16>());
        assert!(is_refresher(&peer_id_r, &peer_id_o) && !is_refresher(&peer_id_o, &peer_id_r));
        let (ek_r, dk_r) = (&kem_r.ek, &kem_r.dk);
        let (ek_o, dk_o) = (&kem_i.ek, &kem_i.dk);
        let th: [u8; 32] = v.get("th (of the V1 session)").array();
        assert_eq!(
            th,
            v1.get(&format!("suite {n}"))
                .get("session")
                .get("th")
                .array::<32>()
        );
        let xid = [0x19u8; 8];
        same("xid", &xid, v.get("xid"));

        // R: PK1.
        let (ct_r, ss_r) = P.kem_encaps(ek_o, &[0x0B; 32]).expect("ok");
        same("ct_R", &ct_r, v.get("ct_R"));
        same("ss_R", &ss_r[..], v.get("ss_R"));
        // O: decapsulates, encapsulates to R, derives, tags.
        assert_eq!(P.kem_decaps(dk_o, &ct_r)[..], ss_r[..]);
        let (ct_o, ss_o) = P.kem_encaps(ek_r, &[0x0C; 32]).expect("ok");
        same("ct_O", &ct_o, v.get("ct_O"));
        same("ss_O", &ss_o[..], v.get("ss_O"));
        assert_eq!(P.kem_decaps(dk_r, &ct_o)[..], ss_o[..]);
        let binding = Binding {
            th: &th,
            peer_id_r: &peer_id_r,
            peer_id_o: &peer_id_o,
            ek_r,
            ek_o,
            ct_r: &ct_r,
            ct_o: &ct_o,
        };
        let pm = pair_master(&P, &binding, &ss_r, &ss_o).expect("ok");
        same("pm", &pm[..], v.get("pm"));
        let keys = derive(&P, &binding, &ss_r, &ss_o).expect("ok");
        same("pair_key", &keys.pair_key[..], v.get("pair_key"));
        same("tag_key", &keys.tag_key[..], v.get("tag_key"));
        let t_o = tag_o(&P, &keys.tag_key, &xid);
        let t_r = tag_r(&P, &keys.tag_key, &xid);
        same("tag_O", &t_o, v.get("tag_O"));
        same("tag_R", &t_r, v.get("tag_R"));
        assert!(tag_matches(&t_o, &v.get("tag_O").array()));
        assert!(!tag_matches(&t_o, &t_r));
        same(
            "pair_key_id",
            &pair_key_id(&P, &keys.pair_key),
            v.get("pair_key_id"),
        );

        // The four frames, in V1's session as its CONF and ACK left it. R is the
        // session's responder (its ACK was counter 0); O is its initiator.
        let (mut o_session, mut r_session) = v1_session(v1.get(&format!("suite {n}")));
        let ack = r_session
            .seal(&P, Class::Ip, false, 0, &[], 0)
            .expect("the ACK");
        same("the ACK", &ack, v1.get(&format!("suite {n}")).get("ACK"));
        o_session.open(&P, &ack, 0).expect("opens");
        let mut r_sender = ControlSender::new();
        let mut o_sender = ControlSender::new();
        let mut r_joiner = ControlReassembly::new();
        let mut o_joiner = ControlReassembly::new();
        let mine = [
            Frame::Pk1 {
                xid,
                ct_r: Box::new(ct_r),
            },
            Frame::Pk2 {
                xid,
                ct_o: Box::new(ct_o),
                tag_o: t_o,
            },
            Frame::Pk3 { xid, tag_r: t_r },
            Frame::PkAck { xid },
        ];
        let theirs = v.get("frames").list();
        assert_eq!(theirs.len(), mine.len());
        for (frame, want) in mine.iter().zip(theirs) {
            let from_r = want.get("from").text() == "R";
            let what = format!("suite {n}, ctype {}", frame.ctype());
            assert_eq!(u64::from(frame.ctype()), want.get("ctype").number());
            same(&format!("{what}: body"), &frame.body(), want.get("body"));
            let (sender, tx, rx, joiner) = if from_r {
                (&mut r_sender, &mut r_session, &mut o_session, &mut o_joiner)
            } else {
                (&mut o_sender, &mut o_session, &mut r_session, &mut r_joiner)
            };
            let segments = sender
                .cut(frame.ctype(), &frame.body(), 1_200)
                .expect("cut");
            assert_eq!(segments.len(), 1, "each fits one segment");
            let unpadded = want.get("frame").bytes();
            same(
                &format!("{what}: frame"),
                &segments[0][..unpadded.len()],
                want.get("frame"),
            );
            let packet = tx
                .seal(&P, Class::Ip, false, 0, &segments[0], 0)
                .expect("seals");
            same(&format!("{what}: packet"), &packet, want.get("packet"));
            // The other end opens it, joins it and decodes the same frame.
            let got = rx.open(&P, &packet, 0).expect("opens");
            assert_eq!(got.what, What::Control);
            let message = joiner
                .add(&got.plaintext, 0)
                .expect("ok")
                .expect("one segment");
            assert_eq!(u64::from(message.msg_no), want.get("msg_no").number());
            assert_eq!(
                &Frame::decode(message.ctype, &message.body).expect("decodes"),
                frame
            );
        }
    }
}

#[test]
fn v15_pair_key_and_tag_key_from_one_pm() {
    let file = vector("v07-v15-biscuit");
    let pm: [u8; 32] = file.get("V15: pm (from V8 suite 1)").array();
    let keys = from_master(&P, &pm).expect("ok");
    same(
        "pair_key",
        &keys.pair_key[..],
        file.get("V15: pair_key = HKDF-Expand(pm, \"k5p pair psk\", 32)"),
    );
    same(
        "tag_key",
        &keys.tag_key[..],
        file.get("V15: tag_key = HKDF-Expand(pm, \"k5p pair tag\", 32)"),
    );
    assert_ne!(keys.pair_key[..], keys.tag_key[..]);
}

#[test]
fn a_frame_decodes_only_at_its_exact_length() {
    let frames = [
        Frame::Pk1 {
            xid: [1; 8],
            ct_r: Box::new([2; 1088]),
        },
        Frame::Pk2 {
            xid: [1; 8],
            ct_o: Box::new([3; 1088]),
            tag_o: [4; 32],
        },
        Frame::Pk3 {
            xid: [1; 8],
            tag_r: [5; 32],
        },
        Frame::PkReq,
        Frame::PkAck { xid: [1; 8] },
        Frame::PkPing,
    ];
    for frame in &frames {
        let body = frame.body();
        assert_eq!(
            &Frame::decode(frame.ctype(), &body).expect("decodes"),
            frame
        );
        let mut longer = body.clone();
        longer.push(0);
        assert_eq!(
            Frame::decode(frame.ctype(), &longer),
            Err(WireError::Length)
        );
        if !body.is_empty() {
            assert_eq!(
                Frame::decode(frame.ctype(), &body[..body.len() - 1]),
                Err(WireError::Length)
            );
        }
    }
    // `PK_PING` is 0x06 with an empty body (draft 51).
    assert_eq!(
        (Frame::PkPing.ctype(), Frame::PkPing.body()),
        (0x06, Vec::new())
    );
    // The other pair-key ctypes (0x07 to 0x0F) are not frames of version 1.
    for ctype in [0x00u8, 0x07, 0x0F, 0x10] {
        assert_eq!(Frame::decode(ctype, &[]), Err(WireError::Type));
    }
}
