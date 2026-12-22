//! The move's pieces by themselves: the transport key, the move file, the receipt, and
//! the laptop's destroying of its copy only after a receipt that verifies.

use super::*;

const P: k5p_crypto::RustCrypto = k5p_crypto::RustCrypto;

fn device(n: u8) -> HybridSecret {
    HybridSecret::from_seed(&P, &[n; 32]).unwrap()
}

fn transport(dev: &HybridSecret, network: [u8; 32]) -> (TransportSecret, Transport) {
    let secret = TransportSecret::generate().unwrap();
    let (x25519, ek) = secret.public(&P);
    let mut t = Transport {
        network_id: network,
        peer_id: k5control::state::peer_id(&P, dev.public()),
        x25519,
        ek,
        sig: Box::new([0; HYBRID_SIG_LEN]),
    };
    t.sig = dev
        .sign(TRANSPORT_LABEL, &t.signed_part(), Rnd::fresh(&mut Os))
        .unwrap();
    (secret, t)
}

/// The seed comes back through the move file, and only with the transport key's secret,
/// for that transport key, unchanged; the transport key verifies under its device key
/// alone; every file reads back as itself.
#[test]
fn the_seed_is_sealed_to_the_transport_key_and_opens_there_alone() {
    let dev = device(0x31);
    let (secret, t) = transport(&dev, [7; 32]);
    assert!(t.verify(dev.public()));
    assert!(!t.verify(device(0x32).public()), "another device's key");
    assert_eq!(Transport::decode(&t.encode()).unwrap(), t);
    let seed = [0x5a; 32];
    let m = seal_seed(&P, &t, &[9; 32], &seed).unwrap();
    assert_eq!(Move::decode(&m.encode()).unwrap(), m);
    assert!(
        !m.encode().windows(32).any(|w| w == seed),
        "the seed in the clear"
    );
    assert_eq!(*open_move(&P, &secret, &t, &m).unwrap(), seed);
    // Another transport key's secret: refused.
    let (other_secret, other_t) = transport(&dev, [7; 32]);
    assert!(open_move(&P, &other_secret, &t, &m).is_err());
    assert!(
        open_move(&P, &other_secret, &other_t, &m).is_err(),
        "sealed to another key"
    );
    // Any byte changed: refused.
    for at in [9, 41, 73, 105, 137, MOVE_LEN - 40, MOVE_LEN - 1] {
        let mut b = m.encode();
        b[at] ^= 1;
        let changed = Move::decode(&b).unwrap();
        assert!(
            open_move(&P, &secret, &t, &changed).is_err(),
            "changed at {at}"
        );
    }
    // A transport key whose peer is another: the binding differs, nothing opens.
    let mut moved_t = t.clone();
    moved_t.peer_id[0] ^= 1;
    assert!(open_move(&P, &secret, &moved_t, &m).is_err());
    // Secrets read back.
    let back = TransportSecret::from_bytes(&secret.to_bytes()).unwrap();
    assert_eq!(*open_move(&P, &back, &t, &m).unwrap(), seed);
}

/// The receipt verifies under the moved key alone; `moved_in` destroys the sealed copy
/// only after one that verifies and names a switch this Mac's log holds, sealed to the
/// transport key the receipt names; then keeps the record under a name of its own and
/// makes the next standby the standby.
#[test]
fn the_sealed_copy_goes_only_after_a_receipt_that_verifies() {
    let moved = device(0x41);
    let mut r = Receipt {
        network_id: [7; 32],
        reroot_id: [9; 32],
        transport_hash: [3; 32],
        sig: Box::new([0; HYBRID_SIG_LEN]),
    };
    r.sig = moved
        .sign(RECEIPT_LABEL, &r.signed_part(), Rnd::fresh(&mut Os))
        .unwrap();
    assert!(r.verify(moved.public()));
    assert!(!r.verify(device(0x42).public()));
    assert_eq!(Receipt::decode(&r.encode()).unwrap(), r);
    let public: [u8; PUBLIC_LEN] = standby::public_bytes(moved.public()).try_into().unwrap();
    let dir = crate::tools::approver::tests::scratch("moved");
    let write = |f: &str, b: &[u8]| fs::write(dir.join(f), b).unwrap();
    write(standby::KEY_FILE, b"sealed");
    write(standby::PUBLIC_FILE, b"public");
    write(standby::NEXT_KEY_FILE, b"next sealed");
    write(standby::NEXT_PUBLIC_FILE, b"next public");
    write(standby::RECORD_FILE, b"the record");
    let mut out = Vec::new();
    // Not yet in the log: refused, nothing destroyed.
    let why = moved_in(&P, &dir, &r.encode(), &public, &mut out).unwrap_err();
    assert!(why.msg.contains("does not name"), "{}", why.msg);
    assert_eq!(fs::read(dir.join(standby::KEY_FILE)).unwrap(), b"sealed");
    // Co-signed here, but sealed to another transport key than the receipt names: refused,
    // nothing destroyed.
    standby::log_line(
        &dir,
        &format!(
            "switch co-signed: re-root {}; …; transport hash {}",
            hex::encode(&[9; 32]),
            hex::encode(&[4; 32])
        ),
    )
    .unwrap();
    let why = moved_in(&P, &dir, &r.encode(), &public, &mut out).unwrap_err();
    assert!(
        why.msg.contains("not the one this Mac sealed"),
        "{}",
        why.msg
    );
    assert_eq!(fs::read(dir.join(standby::KEY_FILE)).unwrap(), b"sealed");
    standby::log_line(
        &dir,
        &format!(
            "switch co-signed: re-root {}; …; transport hash {}",
            hex::encode(&[9; 32]),
            hex::encode(&[3; 32])
        ),
    )
    .unwrap();
    // A receipt by another key: refused, nothing destroyed.
    let mut forged = r.clone();
    forged.sig = device(0x42)
        .sign(RECEIPT_LABEL, &r.signed_part(), Rnd::fresh(&mut Os))
        .unwrap();
    let why = moved_in(&P, &dir, &forged.encode(), &public, &mut out).unwrap_err();
    assert!(
        why.msg.contains("not signed by this standby key"),
        "{}",
        why.msg
    );
    assert_eq!(fs::read(dir.join(standby::KEY_FILE)).unwrap(), b"sealed");
    // The real one: the copy goes, the next standby takes its place, the log says so.
    moved_in(&P, &dir, &r.encode(), &public, &mut out).unwrap();
    assert_eq!(
        fs::read(dir.join(standby::KEY_FILE)).unwrap(),
        b"next sealed"
    );
    assert_eq!(
        fs::read(dir.join(standby::PUBLIC_FILE)).unwrap(),
        b"next public"
    );
    assert!(!dir.join(standby::NEXT_KEY_FILE).exists());
    // The record kept under a name of its own.
    assert!(!dir.join(standby::RECORD_FILE).exists());
    assert_eq!(
        fs::read(dir.join(format!(
            "{}{}",
            standby::MOVED_RECORD_PREFIX,
            &hex::encode(&[9; 32])[..16]
        )))
        .unwrap(),
        b"the record"
    );
    let log = fs::read_to_string(dir.join(standby::LOG_FILE)).unwrap();
    assert!(log.contains("moved: receipt for re-root"), "{log}");
    let said = String::from_utf8(out).unwrap();
    assert!(said.contains("STATED LIMIT"), "{said}");
    let _ = fs::remove_dir_all(&dir);
}

/// The record reads back as written: positions, and a co-signed entry beside one.
#[test]
fn the_standby_record_reads_back() {
    let dir = crate::tools::approver::tests::scratch("record");
    assert!(standby::read_records(&dir).unwrap().positions.is_empty());
    let records = k5signer::StandbyRecords {
        positions: vec![
            k5signer::Position {
                prev: [1; 32],
                entry_id: [2; 32],
                signed: None,
                held_by: None,
                reroot: true,
            },
            k5signer::Position {
                prev: [3; 32],
                entry_id: [4; 32],
                signed: Some(vec![5, 6, 7]),
                held_by: None,
                reroot: true,
            },
        ],
    };
    standby::write_records(&dir, &records).unwrap();
    assert_eq!(standby::read_records(&dir).unwrap(), records);
    let _ = fs::remove_dir_all(&dir);
}

/// The standby's record is saved before its signature: a save that fails signs nothing;
/// a save that works is called first with the position and no signature, then with the
/// co-signed entry; a second body on the same head is refused by the record.
#[test]
fn the_standby_saves_its_record_before_it_signs() {
    use crate::tools::approver::tests::{SoftKey, network};
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (st, m) = network(&[&a, &b]);
    let next = device(0x59).public().clone();
    let switch = |time: u64| {
        let body = crate::tools::reroot::build(
            &P,
            &m,
            &[crate::tools::reroot::Edit::SignerSwitch {
                next: next.clone(),
                old: k5control::state::peer_id(&P, device(0x42).public()),
                keep: false,
            }],
            time,
            false,
            0,
        )
        .unwrap();
        SignedEntry {
            body,
            approvals: Vec::new(),
            device_sig: None,
            cosign: None,
        }
        .encode()
    };
    let standby = device(0x44);
    assert_eq!(
        standby.public(),
        &st.standby,
        "the approver tests' standby seed"
    );
    let entry = switch(5);
    // A save that fails: nothing signed.
    let r = standby_sign(&P, &standby, &st, &entry, Default::default(), &mut |_| {
        Err(Fail::no("the disk is full"))
    });
    assert!(r.is_err(), "signed though its record was not saved");
    // A save that works: first the position alone, then the co-signed entry.
    let mut saved: Vec<k5signer::StandbyRecords> = Vec::new();
    let signed = standby_sign(&P, &standby, &st, &entry, Default::default(), &mut |r| {
        saved.push(r.clone());
        Ok(())
    })
    .unwrap();
    assert_eq!(saved.len(), 2);
    assert!(saved[0].positions[0].signed.is_none());
    assert_eq!(saved[1].positions[0].signed.as_deref(), Some(&signed[..]));
    let co = SignedEntry::decode(&signed).unwrap();
    co.verify_cosign(&st.standby).unwrap();
    // Another body on the same head: refused by the record.
    let other = switch(6);
    assert!(standby_sign(&P, &standby, &st, &other, saved[1].clone(), &mut |_| Ok(())).is_err());
}

/// A host directory as `--prepare` leaves it: a configuration, `m`'s roster as its
/// state, and `keys/`. The directory, its `keys/`, the configuration's path and the
/// configuration.
fn host(m: &k5roster::reroot::Machine, name: &str) -> (PathBuf, PathBuf, PathBuf, Config) {
    let dir = crate::tools::approver::tests::scratch(name);
    let keys = dir.join("keys");
    fs::create_dir_all(&keys).unwrap();
    fs::set_permissions(&keys, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let conf = dir.join("k5net.conf");
    fs::write(
        &conf,
        format!(
            "network-id {}\naddress 198.18.0.30\nmesh 198.18.0.0/24\nlisten 127.0.0.1:1\n\
             mtu 1400\nrole member\nstate-dir {}\nsocket {}\nuser-socket off\nlog info\n",
            hex::encode(&m.log().network_id()),
            dir.display(),
            dir.join("k5net.sock").display()
        ),
    )
    .unwrap();
    fs::write(dir.join("state"), k5node::files::state(&P, &m.saved())).unwrap();
    let cfg = crate::run::read_config(&conf).unwrap();
    (dir, keys, conf, cfg)
}

/// `body` approved by `keys`, in the order of their key records.
fn approved(
    body: k5control::entry::Body,
    keys: &[&crate::tools::approver::tests::SoftKey],
) -> SignedEntry {
    use crate::tools::approver::ApprovalKey as _;
    let digest = body.approval_digest(&P);
    let mut approvals: Vec<k5control::entry::Approval> = keys
        .iter()
        .map(|k| k5control::entry::Approval::Keyed(k.record(), k.sign_digest(&digest)))
        .collect();
    approvals.sort_by_key(|x| match x {
        k5control::entry::Approval::Keyed(r, _) => *r,
        k5control::entry::Approval::Indexed(..) => [0xff; 34],
    });
    SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    }
}

/// The switch to the approver tests' standby, its old signer's machine (`sig`) removed.
fn switch_body(m: &k5roster::reroot::Machine, time: u64) -> k5control::entry::Body {
    crate::tools::reroot::build(
        &P,
        m,
        &[crate::tools::reroot::Edit::SignerSwitch {
            next: device(0x59).public().clone(),
            old: k5control::state::peer_id(&P, device(0x42).public()),
            keep: false,
        }],
        time,
        false,
        0,
    )
    .unwrap()
}

/// The new host takes only what its own roster takes (control §5.3, §4.3) and only a
/// seed that gives the key the co-signed switch names as active. A made-up re-root that
/// names a key of its maker's as active, co-signed by it, with a move file of that key's
/// seed: refused, nothing kept as its signer key, the transport key kept. A switch to the
/// standby that the roster's own rule refuses (no approvals): the same. A move file
/// sealed from another seed: the same. The right one is taken, a receipt written that
/// verifies under the standby, the transport key destroyed, and the host's log names the
/// re-root, the transport key and the receipt, with no key in it.
#[test]
fn the_host_takes_only_the_seed_of_the_switchs_active_key() {
    use crate::tools::approver::tests::{SoftKey, network};
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (st, m) = network(&[&a, &b]);
    let (dir, keys, _conf, cfg) = host(&m, "take");
    // The host's transport key, its secret where `--prepare` keeps it.
    let dev = device(0x31);
    let (secret, t) = transport(&dev, m.log().network_id());
    write_new(&keys.join(TRANSPORT_SECRET), &secret.to_bytes(), 0o600).unwrap();
    fs::write(dir.join(TRANSPORT_PUBLIC), t.encode()).unwrap();
    let mut out = Vec::new();
    let nothing_kept = |what: &str| {
        assert!(!keys.join("signer-key").exists(), "{what}: a key kept");
        assert!(
            keys.join(TRANSPORT_SECRET).exists(),
            "{what}: the transport key not kept for another try"
        );
    };
    // A made-up pair: a re-root naming the maker's key as active, co-signed by it, and
    // that key's seed sealed to this host's transport key.
    let maker = device(0x77);
    let forged = crate::tools::reroot::build(
        &P,
        &m,
        &[crate::tools::reroot::Edit::SignerNew(
            maker.public().clone(),
        )],
        5,
        false,
        0,
    )
    .unwrap();
    let forged_id = forged.entry_id(&P);
    let mut forged = SignedEntry {
        body: forged,
        approvals: Vec::new(),
        device_sig: None,
        cosign: None,
    };
    forged.cosign = Some(
        maker
            .sign(b"k5r cosign", &forged.cosign_object(), Rnd::fresh(&mut Os))
            .unwrap(),
    );
    let forged_file = dir.join("forged.cosigned");
    fs::write(&forged_file, forged.encode()).unwrap();
    let forged_move = dir.join("forged.move");
    fs::write(
        &forged_move,
        seal_seed(&P, &t, &forged_id, &[0x77; 32]).unwrap().encode(),
    )
    .unwrap();
    let why = take(&P, &cfg, &forged_move, &forged_file, None, None, &mut out).unwrap_err();
    assert!(
        why.msg
            .contains("not a switch to this network's standby key"),
        "{}",
        why.msg
    );
    nothing_kept("a made-up re-root");
    // A switch to the standby with no approvals, co-signed by the standby: refused by the
    // roster's rule.
    let standby = device(0x44);
    let bare = SignedEntry {
        body: switch_body(&m, 5),
        approvals: Vec::new(),
        device_sig: None,
        cosign: None,
    };
    let bare_id = bare.body.entry_id(&P);
    let bare_signed = standby_sign(
        &P,
        &standby,
        &st,
        &bare.encode(),
        Default::default(),
        &mut |_| Ok(()),
    )
    .unwrap();
    let bare_file = dir.join("bare.cosigned");
    fs::write(&bare_file, &bare_signed).unwrap();
    let bare_move = dir.join("bare.move");
    fs::write(
        &bare_move,
        seal_seed(&P, &t, &bare_id, &[0x44; 32]).unwrap().encode(),
    )
    .unwrap();
    let why = take(&P, &cfg, &bare_move, &bare_file, None, None, &mut out).unwrap_err();
    assert!(
        why.msg.contains("refused by this host's roster"),
        "{}",
        why.msg
    );
    nothing_kept("an unapproved switch");
    // The approved switch, co-signed by the standby.
    let entry = approved(switch_body(&m, 6), &[&a, &b]);
    let id = entry.body.entry_id(&P);
    let signed = standby_sign(
        &P,
        &standby,
        &st,
        &entry.encode(),
        Default::default(),
        &mut |_| Ok(()),
    )
    .unwrap();
    let cosigned = dir.join("switch.cosigned");
    fs::write(&cosigned, &signed).unwrap();
    // A move file of another seed: refused, nothing kept.
    let wrong = dir.join("wrong.move");
    fs::write(
        &wrong,
        seal_seed(&P, &t, &id, &[0x66; 32]).unwrap().encode(),
    )
    .unwrap();
    let why = take(&P, &cfg, &wrong, &cosigned, None, None, &mut out).unwrap_err();
    assert!(
        why.msg
            .contains("does not give the key the switch makes active"),
        "{}",
        why.msg
    );
    nothing_kept("a wrong seed");
    assert!(
        !dir.join(HOST_LOG).exists(),
        "a refused take logged as taken"
    );
    // The standby's own seed: taken.
    let right = dir.join("right.move");
    let mv = seal_seed(&P, &t, &id, &[0x44; 32]).unwrap();
    fs::write(&right, mv.encode()).unwrap();
    take(&P, &cfg, &right, &cosigned, None, None, &mut out).unwrap();
    let kept = fs::read(keys.join("signer-key")).unwrap();
    assert_eq!(&kept[1..], &[0x44; 32]);
    assert!(
        !keys.join(TRANSPORT_SECRET).exists(),
        "the transport key kept after the take"
    );
    let receipt = fs::read(dir.join("standby-receipt")).unwrap();
    let r = Receipt::decode(&receipt).unwrap();
    assert!(r.verify(standby.public()));
    assert_eq!(r.reroot_id, id);
    assert_eq!(r.transport_hash, mv.transport_hash);
    // The host's log of the move: the re-root, the transport key, the receipt; no key.
    let log = fs::read_to_string(dir.join(HOST_LOG)).unwrap();
    for said in [
        format!("taken: re-root {}", hex::encode(&id)),
        format!("transport key {}", t.fingerprint(&P)),
        format!("transport hash {}", hex::encode(&mv.transport_hash)),
        format!("receipt {}", fp128(&P, RECEIPT_LABEL, &receipt)),
    ] {
        assert!(log.contains(&said), "the host's log lacks {said:?}: {log}");
    }
    for secret_text in [hex::encode(&[0x44u8; 32]), hex::encode(&secret.to_bytes())] {
        assert!(
            !log.contains(&secret_text),
            "key material in the host's log"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

/// `k5net standby receipt`: the receipt of the host's last take made again, for the same
/// network, re-root and transport key's hash, by the moved key; never over a file, and
/// never by a key that is not the moved one.
#[test]
fn a_lost_receipt_is_made_again_by_the_moved_key_alone() {
    use crate::tools::approver::tests::{SoftKey, network};
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (st, m) = network(&[&a, &b]);
    let (dir, keys, conf, cfg) = host(&m, "receipt");
    let (secret, t) = transport(&device(0x31), m.log().network_id());
    write_new(&keys.join(TRANSPORT_SECRET), &secret.to_bytes(), 0o600).unwrap();
    fs::write(dir.join(TRANSPORT_PUBLIC), t.encode()).unwrap();
    let standby = device(0x44);
    let entry = approved(switch_body(&m, 6), &[&a, &b]);
    let id = entry.body.entry_id(&P);
    let signed = standby_sign(
        &P,
        &standby,
        &st,
        &entry.encode(),
        Default::default(),
        &mut |_| Ok(()),
    )
    .unwrap();
    let cosigned = dir.join("switch.cosigned");
    fs::write(&cosigned, &signed).unwrap();
    let mv = dir.join("switch.move");
    fs::write(&mv, seal_seed(&P, &t, &id, &[0x44; 32]).unwrap().encode()).unwrap();
    let mut out = Vec::new();
    take(&P, &cfg, &mv, &cosigned, None, None, &mut out).unwrap();
    let first = Receipt::decode(&fs::read(dir.join("standby-receipt")).unwrap()).unwrap();
    let args = |extra: &[&str]| -> Vec<String> {
        let mut v = vec!["--config".to_string(), conf.display().to_string()];
        v.extend(extra.iter().map(|s| s.to_string()));
        v
    };
    // The receipt is still there: never written over.
    let why = receipt_main(&P, &args(&[]), &mut out).unwrap_err();
    assert!(why.msg.contains("never writes over a file"), "{}", why.msg);
    // Lost: made again, the same signed bytes, by the moved key.
    let again = dir.join("again.receipt");
    receipt_main(
        &P,
        &args(&["--out", &again.display().to_string()]),
        &mut out,
    )
    .unwrap();
    let r = Receipt::decode(&fs::read(&again).unwrap()).unwrap();
    assert_eq!(r.signed_part(), first.signed_part());
    assert!(r.verify(standby.public()));
    let log = fs::read_to_string(dir.join(HOST_LOG)).unwrap();
    assert!(log.contains("receipt made again"), "{log}");
    // The host's signer key is another now: nothing signed.
    fs::remove_file(keys.join("signer-key")).unwrap();
    let mut other = vec![crate::node::run::KEY_FILE_VERSION];
    other.extend_from_slice(&[0x55; 32]);
    write_new(&keys.join("signer-key"), &other, 0o600).unwrap();
    let third = dir.join("third.receipt");
    let why = receipt_main(
        &P,
        &args(&["--out", &third.display().to_string()]),
        &mut out,
    )
    .unwrap_err();
    assert!(why.msg.contains("is not the moved key"), "{}", why.msg);
    assert!(!third.exists(), "a receipt by another key");
    let _ = fs::remove_dir_all(&dir);
}

/// After the move, a sealed copy of the standby restored on this Mac (the stated limit)
/// signs no second re-root on a head its record names: `standby moved` keeps the record
/// under a name of its own, and `cosign-standby` reads it, before any Touch ID.
#[test]
fn a_sealed_copy_restored_after_the_move_signs_no_second_switch_on_its_head() {
    use crate::tools::approver::tests::{SoftKey, network, scratch};
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (_st, m) = network(&[&a, &b]);
    let (dir, _keys, conf, _cfg) = host(&m, "restored");
    let laptop = scratch("restored-laptop");
    let standby = device(0x44);
    let alpha = device(0x41);
    let with_alpha = |time: u64| {
        crate::tools::reroot::build(
            &P,
            &m,
            &[
                crate::tools::reroot::Edit::SignerSwitch {
                    next: device(0x59).public().clone(),
                    old: k5control::state::peer_id(&P, device(0x42).public()),
                    keep: false,
                },
                crate::tools::reroot::Edit::Role(crate::tools::state_name("alpha").unwrap(), 5),
            ],
            time,
            false,
            0,
        )
        .unwrap()
    };
    let first = approved(with_alpha(5), &[&a, &b]);
    let first_id = first.body.entry_id(&P);
    let second = approved(with_alpha(6), &[&a, &b]);
    let second_id = second.body.entry_id(&P);
    assert_eq!(first.body.prev, second.body.prev, "one head");
    // The first switch was co-signed here and moved: its record and its log line.
    standby::write_records(
        &laptop,
        &k5signer::StandbyRecords {
            positions: vec![k5signer::Position {
                prev: first.body.prev,
                entry_id: first_id,
                signed: Some(vec![1, 2, 3]),
                held_by: None,
                reroot: true,
            }],
        },
    )
    .unwrap();
    let hash = [3u8; 32];
    standby::log_line(
        &laptop,
        &format!(
            "switch co-signed: re-root {}; moved to alpha (peer …), transport key …; transport \
             hash {}",
            hex::encode(&first_id),
            hex::encode(&hash)
        ),
    )
    .unwrap();
    fs::write(laptop.join(standby::KEY_FILE), b"sealed").unwrap();
    fs::write(laptop.join(standby::PUBLIC_FILE), b"public").unwrap();
    let mut r = Receipt {
        network_id: m.log().network_id(),
        reroot_id: first_id,
        transport_hash: hash,
        sig: Box::new([0; HYBRID_SIG_LEN]),
    };
    r.sig = standby
        .sign(RECEIPT_LABEL, &r.signed_part(), Rnd::fresh(&mut Os))
        .unwrap();
    let public: [u8; PUBLIC_LEN] = standby::public_bytes(standby.public()).try_into().unwrap();
    let mut out = Vec::new();
    moved_in(&P, &laptop, &r.encode(), &public, &mut out).unwrap();
    assert!(!laptop.join(standby::RECORD_FILE).exists());
    let kept = laptop.join(format!(
        "{}{}",
        standby::MOVED_RECORD_PREFIX,
        &hex::encode(&first_id)[..16]
    ));
    assert!(kept.exists(), "the record not kept");
    // The sealed copy restored; a second switch on the same head offered to it.
    fs::write(laptop.join(standby::KEY_FILE), b"sealed").unwrap();
    struct Never;
    impl SeedOpener for Never {
        fn open(&self, _: &Path, _: &str) -> Result<(Zeroizing<[u8; 32]>, HybridPublic), Fail> {
            panic!("the restored standby's seed was opened for a second switch on its head");
        }
    }
    let approved_file = dir.join("second.approved");
    fs::write(&approved_file, second.encode()).unwrap();
    let (_, t) = transport(&alpha, m.log().network_id());
    let transport_file = dir.join("alpha.transport");
    fs::write(&transport_file, t.encode()).unwrap();
    let args: Vec<String> = [
        approved_file.display().to_string(),
        "--to".into(),
        crate::tools::hybrid_fp(&P, alpha.public()),
        "--transport".into(),
        transport_file.display().to_string(),
        "--config".into(),
        conf.display().to_string(),
        "--approver-dir".into(),
        laptop.display().to_string(),
        "--confirm".into(),
        hex::encode(&second_id),
    ]
    .to_vec();
    let why = cosign_standby(&P, &args, &mut out, &Never).unwrap_err();
    assert!(
        why.msg.contains("has signed another re-root on head"),
        "{}",
        why.msg
    );
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&laptop);
}

/// `cosign-standby`'s step 2 (control §5.3): the receiving member is the one named with
/// `--to`, by its device key's fingerprint. A transport key signed by any other member with
/// the role signer, the old signer's machine kept by the switch among them, is refused
/// before any Touch ID; `--to` that names no such member is refused; the named one's is
/// taken.
#[test]
fn only_the_member_named_with_to_receives_the_key() {
    use crate::tools::approver::ApprovalKey as _;
    use crate::tools::approver::tests::{SoftKey, network};
    use crate::tools::reroot::Edit;
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (st, m) = network(&[&a, &b]);
    let (alpha, sig) = (device(0x41), device(0x42));
    let sig_peer = k5control::state::peer_id(&P, sig.public());
    // The switch keeps the old signer's machine (sig) and makes alpha the new signer's.
    let body = crate::tools::reroot::build(
        &P,
        &m,
        &[
            Edit::SignerSwitch {
                next: device(0x59).public().clone(),
                old: sig_peer,
                keep: true,
            },
            Edit::Role(crate::tools::state_name("alpha").unwrap(), 5),
        ],
        5,
        false,
        0,
    )
    .unwrap();
    let digest = body.approval_digest(&P);
    let mut approvals: Vec<k5control::entry::Approval> = [&a, &b]
        .iter()
        .map(|k| k5control::entry::Approval::Keyed(k.record(), k.sign_digest(&digest)))
        .collect();
    approvals.sort_by_key(|x| match x {
        k5control::entry::Approval::Keyed(r, _) => *r,
        k5control::entry::Approval::Indexed(..) => [0xff; 34],
    });
    let entry = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    let to = crate::tools::hybrid_fp(&P, alpha.public());
    let network = m.log().network_id();
    // The old signer's machine signs a transport key: refused, though it has the role signer.
    let (_, from_sig) = transport(&sig, network);
    let why = judge_switch(&P, &st, &m, &entry, &from_sig, &to)
        .unwrap_err()
        .msg;
    assert!(why.contains("is sig's, not alpha's"), "{why}");
    // --to that names no member with the role signer: refused.
    let (_, from_alpha) = transport(&alpha, network);
    let why = judge_switch(&P, &st, &m, &entry, &from_alpha, "0000 1111")
        .unwrap_err()
        .msg;
    assert!(why.contains("--to names no member"), "{why}");
    // The named member's own: taken, written either case and with or without spaces.
    let (name, _) = judge_switch(
        &P,
        &st,
        &m,
        &entry,
        &from_alpha,
        &to.to_uppercase().replace(' ', ""),
    )
    .unwrap();
    assert_eq!(name, "alpha");
}

/// A take on a host frozen at a fork (control §4.2), its head one entry further (the
/// stated limit), of a switch built on the head of the other branch (`reroot build
/// --on`, ruled (a)): the host's roster judges it there, as the approvers' review does,
/// and the seed is taken.
#[test]
fn a_frozen_host_takes_a_switch_built_on_another_branch_head() {
    use crate::tools::approver::tests::{SoftKey, network};
    use crate::tools::reroot::{Edit, build_on, entry_fp, tests::fork_halves};
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (_, mut m) = network(&[&a, &b]);
    let parent = m.log().head();
    let (x, y) = fork_halves(&m, &[&a, &b]);
    let id = |e: &[u8]| SignedEntry::decode(e).unwrap().body.entry_id(&P);
    m.give(&P, &x);
    m.give(&P, &y);
    assert_eq!(m.log().frozen(), Some(parent));
    assert_eq!(m.log().head(), id(&x));
    let body = build_on(
        &P,
        &m,
        &[Edit::SignerSwitch {
            next: device(0x59).public().clone(),
            old: k5control::state::peer_id(&P, device(0x42).public()),
            keep: false,
        }],
        6,
        false,
        0,
        Some(&entry_fp(&P, &id(&y))),
    )
    .unwrap();
    assert_eq!(body.prev, id(&y), "on the other branch's head");
    let entry = approved(body, &[&a, &b]);
    let switch_id = entry.body.entry_id(&P);
    let (dir, keys, _conf, cfg) = host(&m, "frozen-take");
    let (secret, t) = transport(&device(0x31), m.log().network_id());
    write_new(&keys.join(TRANSPORT_SECRET), &secret.to_bytes(), 0o600).unwrap();
    fs::write(dir.join(TRANSPORT_PUBLIC), t.encode()).unwrap();
    let standby = device(0x44);
    let own = m.log().state().clone();
    let signed = standby_sign(
        &P,
        &standby,
        &own,
        &entry.encode(),
        Default::default(),
        &mut |_| Ok(()),
    )
    .unwrap();
    let cosigned = dir.join("switch.cosigned");
    fs::write(&cosigned, &signed).unwrap();
    let mv = dir.join("switch.move");
    fs::write(
        &mv,
        seal_seed(&P, &t, &switch_id, &[0x44; 32]).unwrap().encode(),
    )
    .unwrap();
    let mut out = Vec::new();
    take(&P, &cfg, &mv, &cosigned, None, None, &mut out).unwrap();
    assert_eq!(
        &fs::read(keys.join("signer-key")).unwrap()[1..],
        &[0x44; 32]
    );
    let _ = fs::remove_dir_all(&dir);
}
